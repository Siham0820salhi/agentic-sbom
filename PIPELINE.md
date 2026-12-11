# Le pipeline de A à Z

Comment les agents se passent le travail, depuis un dossier de projet à analyser
jusqu'au rapport remis.

Ce document décrit **ce que le code fait**, pas ce qu'il devrait faire. Chaque étape
cite le fichier et la fonction qui l'exécutent.

---

## 0. En une phrase

```
dossier du projet
   → A1 inventaire et SBOM
   → A2 vulnérabilités
   → A3 atteignabilité
   → A4 remédiation
   → A5 restitution
   → scan.json · sbom.cdx.json · rapport.html · rapport.pdf
```

Entre ces agents, **personne ne s'appelle directement**. Un graphe LangGraph décide
quel nœud s'exécute, et le travail circule par un **état partagé** — jamais par un appel
de fonction d'un agent à un autre. C'est ce qui permet le parallélisme, la reprise après
interruption, et l'isolement des échecs.

---

## 1. Ce qui déclenche une analyse

Trois portes d'entrée, une seule mécanique derrière.

| Entrée | Chemin |
|---|---|
| `agenticsbom scan --path <dossier>` | `cli.py` → `main()` → `run_scan()` |
| Tableau de bord, page « Analyser un projet » | `dashboard/main.py` → `worker/service.py` → **sous-processus** → la commande ci-dessus |
| `python evaluation/run_evaluation.py` | boucle sur le corpus → `run_scan()` |

Le tableau de bord ne lance **jamais** l'analyse dans son propre processus. Il démarre
un processus séparé, exactement comme vous le feriez depuis un terminal, et affiche la
commande qu'il exécute.

`run_scan()` (`cli.py`) fait trois choses, dans cet ordre :

1. construit la configuration du scan (`RunConfig`) : quelles sources sont activées,
   mode non interactif ;
2. ouvre **un seul** client HTTP pour toute l'analyse (`tools/http.py`) ;
3. construit le graphe avec les **vrais** nœuds (`RealNodes`) et l'exécute.

---

## 2. L'état partagé : comment le travail circule

Tous les nœuds reçoivent et renvoient des morceaux du même dictionnaire typé
(`orchestration/state.py`, `ScanState`). Un nœud ne renvoie que **ce qu'il ajoute** ;
LangGraph fusionne.

La fusion n'est pas naïve. Chaque champ a sa règle :

| Champ | Règle de fusion | Pourquoi |
|---|---|---|
| `findings`, `remediation_items` | `merge_by_key` | Rejouer une analyse après reprise ne doit pas créer de doublon |
| `trace`, `errors` | `concat` | Une trace est un journal : rien ne s'écrase |
| `counters` | `sum_counters` | Des tâches parallèles comptent chacune leur part |
| le reste | dernière écriture | Valeur unique, pas d'accumulation |

La clé d'un résultat est la chaîne `"<vuln_id>|<purl>"`, et non un tuple : elle doit
survivre à la sérialisation d'un point de reprise.

---

## 3. Agent 1 — Générateur-SBOM

**Trois nœuds**, exécutés en séquence.

| Nœud | Fonction | Ce qu'il fait |
|---|---|---|
| `a1_detect` | `cli.py:a1_detect` | Repère les fichiers de dépendances et **analyse les imports du code** par arbre syntaxique (`tools/python_imports.py`). Le code n'est jamais importé ni exécuté |
| `a1_choose` | `cli.py:a1_choose` | Choisit **un** fichier : `uv.lock` et `poetry.lock` priment sur `requirements.txt`, qui prime sur `pyproject.toml` |
| `a1_build` | `cli.py:a1_build` | Lit le fichier choisi (`tools/lockfiles.py`), construit le SBOM (`services/sbom_builder.py`) |

**Ce que `a1_build` produit, et qui décide de tout le reste :**

- les composants, avec leur PURL et leur version ;
- les **arêtes parent → enfant**, donc le graphe de dépendances ;
- la **profondeur** de chaque composant, calculée depuis la racine ;
- le type : `DIRECT`, `TRANSITIVE`, ou `UNKNOWN` ;
- une **qualité calculée** (`COMPLETE`, `PARTIAL`, `INSUFFICIENT_DATA`) et ses limites.

> **Le point qui décide du reste.** Un `requirements.txt` ne porte aucune arête : les
> dépendances transitives y sont **inconnues**, pas absentes. C'est pourquoi le corpus
> d'origine compte zéro transitive, et pourquoi un second corpus décrit par `uv.lock`
> a été construit.

**Syft** (option `--syft`) intervient *après* le graphe, dans `run_scan()`. Il donne un
second avis sur l'inventaire et **ne remplace rien** : aucune vulnérabilité ne dépend
de lui.

---

## 4. Agent 2 — Vérificateur-CVE

**Six nœuds**, et c'est l'agent le plus complexe. Il compte deux étapes pour une raison
précise, expliquée plus bas.

### Étape 1 — collecte

`a2_plan` → *fan-out* → `a2_query_source` (une tâche par source activée) → `a2_merge`

Le routeur `plan_source_queries` crée **une tâche par source**. Chaque tâche lit la
source qu'on lui confie :

- **OSV** est interrogée par lot (`tools/osv.py`, `querybatch` paginé) ;
- **NVD** est *reportée* : elle s'interroge par identifiant CVE, qui n'existe pas
  encore à ce stade ;
- toute autre source est marquée `SKIPPED`, jamais simulée.

`a2_merge` récupère le détail de chaque avis et **réécrit les alias CVE** dans la liste
des identifiants.

> **Pourquoi deux étapes.** OSV répond en `GHSA-…` et `PYSEC-…`. NVD s'interroge par
> `CVE-…`. Sans cette réécriture, l'étape d'enrichissement n'aurait rien à enrichir.

### Étape 2 — enrichissement

`plan_enrichment` → *fan-out* → `a2_enrich` → `a2_consolidate` → `a2_reconcile`

`a2_enrich` interroge NVD lorsqu'elle est activée, et ajoute les notations CVSS
officielles. **Une notation existante n'est jamais écrasée** : les scores s'ajoutent,
avec leur source.

`a2_consolidate` applique la comparaison de versions (`services/version_matcher.py`,
PEP 440 et événements OSV) : un avis ne devient une vulnérabilité que si la version
installée tombe réellement dans la plage affectée.

`a2_reconcile` compare les sources entre elles et **écrit les contradictions** plutôt
que de trancher.

**Grype** (option `--grype`) intervient après le graphe : il analyse le SBOM que le
projet vient de produire — pas le dossier — de sorte que les deux analyses portent sur
exactement les mêmes composants.

---

## 5. Agent 3 — Évaluateur-Atteignabilité

`plan_reachability` → *fan-out* → `a3_analyze_vuln` (**une tâche par vulnérabilité**) →
`a3_collect`

Chaque tâche appelle `services/reachability.py:analyse()`, qui dispose de trois choses :
la vulnérabilité, le SBOM (donc le graphe), et le relevé d'imports de `a1_detect`.

**Les quatre statuts possibles, et pourquoi l'un est absent :**

| Statut | Quand |
|---|---|
| `REACHABLE` | **Jamais produit.** Il faudrait démontrer que la fonction vulnérable est appelée |
| `POTENTIALLY_USED` | Le paquet est importé par le code, **ou** un parent qui l'entraîne l'est |
| `NOT_DEMONSTRATED` | Aucun chemin d'usage démontré dans le périmètre examiné |
| `UNKNOWN` | Données insuffisantes, ou le nœud a échoué |

C'est ici que le graphe de dépendances sert vraiment : une transitive dont le parent
est importé est remontée en `POTENTIALLY_USED`, **avec son chemin de dépendance en
preuve**. C'est aussi pourquoi l'atteignabilité dépriorise moins les transitives (49 %)
que les directes (78 %).

Chaque résultat porte son **périmètre analysé** et ses **limites**.

---

## 6. Agent 4 — Planificateur-Mise-à-Jour

`plan_remediation` → *fan-out* → `a4_plan_vuln` (une tâche par vulnérabilité) →
`a4_consolidate`

`services/remediation.py:plan()` construit les options de correction et applique **huit
règles ordinales** :

| Règle | Condition | Priorité |
|---|---|---|
| `R1` | paquet utilisé, CVSS ≥ 9 | Critique |
| `R2` | paquet utilisé, CVSS ≥ 7 | Élevée |
| `R3` | paquet utilisé, autre score | Moyenne |
| `R4`–`R5` | atteignabilité inconnue | Élevée à moyenne |
| `R6` | non démontré, mais CVSS ≥ 9 | **Moyenne**, jamais faible |
| `R7` | non démontré | Faible |
| `R8` | **aucun score** | **Non calculée**, jamais faible |

Chaque élément porte **l'identifiant de la règle** qui l'a produit : la priorité est
auditable, pas opaque. Il n'existe aucun score de sécurité global.

Les commandes de mise à jour sont **construites, jamais exécutées**, et passent une
liste blanche qui refuse tuyaux et chaînage.

Puis vient `human_review`, qui peut **interrompre** l'exécution (`interrupt()`) si le
mode interactif est actif. L'analyse reprend ensuite là où elle s'était arrêtée.

---

## 7. Agent 5 — Restitution

`a5_facts` → `a5_narrate` → `a5_validate` → `a5_export` → `finalize`

| Nœud | Ce qu'il fait |
|---|---|
| `a5_facts` | Construit la **fiche de faits** typée : tous les chiffres y sont, et viennent du code |
| `a5_narrate` | Rédige les sections. **Aucun modèle de langage n'est appelé** : des gabarits déterministes, marqués `generated_by="TEMPLATE"` |
| `a5_validate` | Vérifie que chaque nombre, version et identifiant du texte existe dans la fiche de faits |
| `a5_export` | Construit le document CycloneDX (`reporting/cyclonedx.py`) |
| `finalize` | Calcule le **statut final** |

> Si un modèle était activé, il ne rédigerait que du texte explicatif, et le validateur
> rejetterait tout texte contenant un chiffre non traçable. **Le code décide, le modèle
> n'arbitrerait que des points bornés.**

### Le statut final

`orchestration/errors.py:final_status()` applique une règle déterministe. Un scan ne
peut être `COMPLETED` que si **toutes** les sources prévues ont répondu. Comme GHSA,
EPSS et KEV ne sont pas interrogées, **tout scan se termine en `COMPLETED_PARTIAL`**.

Ce n'est pas un échec : c'est le refus de se déclarer complet.

---

## 8. L'écriture des fichiers

De retour dans `cli.py:main()`, quatre fichiers sont écrits dans
`output/scans/<scan-id>/` :

| Fichier | Contenu |
|---|---|
| `scan.json` | Toutes les données, revalidables par les contrats |
| `sbom.cdx.json` | Le SBOM CycloneDX 1.5, **validé contre le schéma officiel** |
| `rapport.html` | Le rapport à consulter à l'écran |
| `rapport.pdf` | Le rapport à transmettre : page de garde, plan, bandeau de couverture partielle sur **chaque** page |

Les deux rapports sont **déterministes** : deux générations sur les mêmes données
donnent deux fichiers identiques octet pour octet.

---

## 9. Ce qui se passe quand ça se passe mal

| Situation | Comportement |
|---|---|
| Un nœud **parallèle** échoue | Isolé (`isolated_node`), produit `UNKNOWN` avec « erreur d'analyse », l'analyse continue |
| Un nœud **séquentiel** échoue | Propage : sans SBOM, il n'y a rien à analyser |
| Un routeur ne produit **aucune** tâche | Le nœud de jointure est atteint quand même. La structure `FanOut` **ne peut pas exister** sans nommer son nœud de jointure |
| Le réseau est coupé | Aucune vulnérabilité trouvée, et le rapport écrit « **non concluant** » |
| Un secret apparaîtrait dans une trace | Les compteurs sont des entiers : une chaîne ne peut pas y entrer |

---

## 10. Le parcours complet, en une image

```
        agenticsbom scan --path <dossier>
                    │
        ┌───────────▼────────────┐
        │  A1  a1_detect         │  imports par AST, fichiers repérés
        │      a1_choose         │  un fichier de dépendances choisi
        │      a1_build          │  SBOM + graphe + profondeur + qualité
        └───────────┬────────────┘
                    │  fan-out : une tâche par source
        ┌───────────▼────────────┐
        │  A2  a2_query_source   │  OSV interrogée ; NVD reportée
        │      a2_merge          │  détail + réécriture des alias CVE
        │      a2_enrich         │  NVD, par identifiant CVE
        │      a2_consolidate    │  PEP 440 : la version est-elle affectée ?
        │      a2_reconcile      │  contradictions écrites, pas tranchées
        └───────────┬────────────┘
                    │  fan-out : une tâche par vulnérabilité
        ┌───────────▼────────────┐
        │  A3  a3_analyze_vuln   │  imports + chemins de dépendance
        │      a3_collect        │  « Atteignable » jamais produit
        └───────────┬────────────┘
                    │  fan-out : une tâche par vulnérabilité
        ┌───────────▼────────────┐
        │  A4  a4_plan_vuln      │  8 règles ordinales, règle citée
        │      a4_consolidate    │  commandes proposées, jamais exécutées
        └───────────┬────────────┘
                    │  interruption possible : revue humaine
        ┌───────────▼────────────┐
        │  A5  a5_facts          │  fiche de faits typée
        │      a5_narrate        │  gabarits — aucun modèle appelé
        │      a5_validate       │  chaque chiffre doit exister dans la fiche
        │      a5_export         │  CycloneDX 1.5
        │      finalize          │  COMPLETED_PARTIAL, par refus de conclure
        └───────────┬────────────┘
                    ▼
     scan.json · sbom.cdx.json · rapport.html · rapport.pdf
```

---

## 11. Pour suivre une analyse soi-même

```powershell
# le pipeline complet, sur un projet qui a un vrai graphe transitif
agenticsbom scan --path .\evaluation\corpus_locked\webapp --scan-id suivi --allow-any-path

# avec les trois sources et les deux outils externes
agenticsbom scan --path .\evaluation\corpus_locked\webapp --scan-id complet `
    --allow-any-path --nvd --syft --grype

# regénérer les rapports sans rejouer l'analyse
agenticsbom report --scan-json .\output\scans\suivi\scan.json
```

Les 19 nœuds et leur câblage se lisent dans `orchestration/graph.py` ; leurs
implémentations réelles dans la classe `RealNodes` de `cli.py`. Pour comprendre un
fichier en particulier, voir [`docs/guide_technique.md`](docs/guide_technique.md).
