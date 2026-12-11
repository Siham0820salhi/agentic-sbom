# Architecture

Synthèse de l'architecture **telle qu'elle est réellement implémentée**. La conception
d'origine est dans `step7` à `step11` ; ce document décrit le code qui existe.

## 1. L'idée directrice : code d'abord, LLM aux points de décision bornés

Le code collecte, valide, compare les versions, calcule les scores, décide des statuts.
Un modèle de langage ne peut qu'expliquer, choisir parmi des options **construites par
le code**, ou proposer des candidats que le code vérifie.

Dans la version livrée, **aucun LLM n'est appelé** : le pipeline tourne entièrement en
mode déterministe. Les cinq prompts existent et leur cohérence avec les schémas est
testée, mais le chemin déterministe est le chemin normal, pas un repli dégradé.

## 2. Les couches, imposées par un test

`tests/architecture/test_import_rules.py` lit les imports du code source par AST. Un
module qui enfreint une règle fait échouer la suite.

```
schemas ─────────────┐                      contrats métier A1 à A5
config ──────────────┤                      seule porte vers l'environnement
runtime ─────────────┤  schemas             contrats d'exécution, ports, inventaire
security ────────────┤  config              texte non fiable, secrets, chemins, uploads
services ────────────┤  schemas runtime security    logique pure
insights ────────────┤  schemas runtime     (non implémenté)
tools ───────────────┤  couches basses      HTTP, OSV, lockfiles, AST
agents ──────────────┤  tools et en dessous (fondu dans cli.py)
orchestration ───────┤  agents et en dessous   le graphe LangGraph
storage ─────────────┤  schemas runtime config  (non implémenté)
reporting ───────────┤  insights storage services security   CycloneDX
worker, cli ─────────┘  tout le reste       câblage
```

**Une porte unique par effet de bord**, et c'est une règle testée, pas une convention :

| Effet de bord | Seul endroit autorisé |
|---|---|
| Réseau (`httpx`) | `tools/http.py` |
| Variables d'environnement | `config.py` (et `tools/runner.py`) |
| Processus externes (`subprocess`) | `tools/runner.py`, `worker/service.py` |
| Extraction d'archives | `security/archive.py` |
| `langgraph` | `orchestration/` |

Interdits partout : `pickle`, `marshal`, `eval`, `exec`, `os.system`, `shell=True`,
`unsafe_allow_html=True`. Et depuis l'incident de rédaction du 11 décembre : **aucun
caractère invisible** dans nos propres sources (protection trojan source).

## 3. Le graphe

19 nœuds, orchestrés par LangGraph 1.3.2. `orchestration/graph.py` est le **seul**
fichier qui importe la bibliothèque ; il ne contient aucune décision, seulement la
traduction en arêtes de ce que `routing.py` a décidé.

```
START → a1_detect → a1_choose → a1_build → ┬→ finalize (données insuffisantes)
                                           └→ a2_plan
a2_plan ⇉ a2_query_source (une tâche par source) → a2_merge
a2_merge ⇉ a2_enrich (une tâche par lot de CVE) → a2_consolidate → a2_reconcile
a2_reconcile ⇉ a3_analyze_vuln (une tâche par vulnérabilité) → a3_collect
a3_collect ⇉ a4_plan_vuln (une tâche par vulnérabilité) → a4_consolidate
a4_consolidate → [human_review] → a5_facts → a5_narrate → a5_validate → a5_export
→ finalize → END
```

Trois mécanismes méritent d'être connus :

**Les routeurs sont des fonctions pures** (`routing.py`), testables sans LangGraph.
Toute décision du graphe est donc vérifiable isolément.

**Le piège du fan-out vide est rendu structurellement impossible.** Un routeur qui
renvoie une liste vide laisse son nœud de jointure inexécuté, et le graphe s'arrête en
silence. Ici, un plan `FanOut` **ne peut pas exister** sans nommer son nœud de
jointure, et `dispatch()` renvoie ce nom quand il n'y a rien à envoyer.

**Les réducteurs décident de la justesse des chiffres.** `findings` et
`remediation_items` fusionnent **par clé** : un résultat réécrit après une reprise
remplace l'ancien au lieu d'être compté deux fois. `events` et `errors` concatènent :
une trace est une histoire. `counters` additionne par clé.

## 4. Les données qui circulent

`ScanState` est un `TypedDict` dont les valeurs sont les contrats Pydantic. Ce qui n'y
entre **jamais** : clés d'API, clients HTTP, limiteurs, connexions, et textes bruts
d'avis — ceux-ci restent dans le cache et sont relus à la demande. Un test parcourt les
clés de l'état et refuse tout nom contenant `key`, `token`, `secret`, `client`,
`session`, `connection`, `limiter`.

Contrainte de LangGraph découverte au câblage : un nœud atteint par `Send` ne reçoit
**que sa charge utile**, jamais l'état complet. Les planificateurs construisent donc des
tâches autonomes, qui emportent `scan_id`, `run_config` et l'objet métier concerné.

## 5. La sérialisation des checkpoints

Mesuré sous Windows avec langgraph 1.3.2 : en mode strict **sans** allow-list, un
contrat revient en `dict` ordinaire, silencieusement. Un nœud recevrait alors un
dictionnaire là où il attend une `Vulnerability`, et la panne surgirait loin de sa
cause.

`orchestration/serde.py` génère l'allow-list par introspection des modules de
contrats — **71 types**, jamais écrits à la main — et un test échoue si un type présent
dans l'état n'y figure pas.

## 6. L'isolement des échecs

| Catégorie | Traitement |
|---|---|
| Attendue (429, SBOM partiel, symbole non validé) | valeur typée, le flux continue |
| Inattendue dans une **tâche parallèle** | l'enveloppe la capte, produit un `UNKNOWN` avec la limite « analysis error » et un `NodeError` ; les autres tâches finissent |
| Inattendue dans un **nœud séquentiel** | **propage volontairement** : une étape qui n'a pas tourné ne doit pas être suivie d'étapes qui font comme si |

Le statut final suit une règle déterministe avec ses motifs codés : `SOURCE_FAILED`,
`SBOM_NOT_COMPLETE`, `NODE_ERROR`, `UNKNOWN_FROM_ERROR`. Les motifs sont des **codes**,
pas des phrases, pour que l'interface anglaise et le rapport français écrivent chacun
leurs mots à partir de la même règle.

## 7. Décisions d'architecture (ADR)

| # | Décision | État |
|---|---|---|
| 001 | Contrats Pydantic comme source de vérité | appliquée |
| 002 | LangGraph, un graphe unique pour tous les modes | **appliquée** |
| 003 | SQLite via SQLAlchemy, mode WAL | non implémentée (export JSON à la place) |
| 004 | Code d'abord, LLM aux points de décision bornés | appliquée |
| 005 | Scan dans un sous-processus, pas dans Streamlit | sans objet (pas de dashboard) |
| 006 | Graphe interactif en Plotly | non implémentée |
| 007 | PDF avec ReportLab | non implémentée |
| 008 | Interface en anglais, rapport en français | partiellement (pas d'interface) |
| 009 | Aucun score de sécurité global | **appliquée** |
| 010 | Retries réseau dans `tools/`, pas dans LangGraph | **appliquée** |
| 011 | PURL comme identifiant stable | **appliquée** |
| 012 | Architecture en couches imposée par test | **appliquée** |
| 013 | Clé composite `vuln_id\|purl` en chaîne, pas en tuple | **appliquée** (un tuple n'est pas une clé JSON valide) |
| 014 | CycloneDX écrit à la main plutôt qu'avec une bibliothèque | **appliquée** (décision D1) |
| 015 | Score CVSS calculé depuis le vecteur, v4.0 non approximé | **appliquée** (décision D4) |

## 8. Ce que l'architecture rend possible et qui n'est pas fait

Les ports et la `Toolbox` existent et sont testés avec un faux par port. Brancher un
dashboard, un stockage SQLite ou un client LLM ne demande donc **aucune modification du
graphe** : seulement une implémentation de port et une ligne de câblage. C'est
précisément ce que les couches protègent.
