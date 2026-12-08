# Étape 8 : conception du dashboard Streamlit

**Statut : conception uniquement. Aucun code de dashboard n'existe.** Interface en **anglais**, documentation technique en **français**. Les contrats Pydantic existants restent la source de vérité : **aucun schéma n'est modifié** (voir §7.3 pour les écarts identifiés).

## 0. Ce qui a été vérifié, et ce qui ne l'a pas été

Essai jetable (hors dépôt, aucun code livré) : Linux, Python 3.12.3, `streamlit 1.68.0` (publié le 2026-12-01), `plotly 7.2.0`, `pandas 3.0.6`, `networkx 3.7`.

| # | Point | Résultat observé |
|---|---|---|
| 1 | API Streamlit nécessaire : `st.navigation`, `st.Page`, `st.fragment(run_every=...)`, `st.dialog`, `st.download_button`, `st.dataframe(on_select, selection_mode)`, `st.query_params`, `st.cache_data`, `st.cache_resource`, `st.plotly_chart(on_select, selection_mode)`, `st.badge`, `st.pills` | Présentes (signatures vérifiées) |
| 2 | Bibliothèques de graphe tierces | `pyvis 0.3.2` (dernière version : 2023-02-24) et `streamlit-agraph 0.0.45` (2023-01-28) : **non maintenues depuis près de 4 ans** |
| 3 | SQLite, lecteur sans attente pendant qu'un processus écrit | Mode journal par défaut : **285 891 erreurs « locked »** pour 142 819 lectures réussies. Mode **WAL** : **0 erreur** sur 227 706 lectures. Essai synthétique (lecteur sans délai d'attente, écrivain unique) : il montre la tendance, pas une performance réelle. |
| 4 | Test automatisé sans navigateur (`AppTest`) | OK : une page lit une base SQLite, recharge des objets `Vulnerability` validés par Pydantic, affiche des `st.metric` ; une interaction (selectbox) met à jour `session_state` ; aucun libellé « safe » ni « not affected » affiché comme verdict |

**Non vérifié** : Windows et Python 3.11 pour Streamlit ; le comportement réel de `run_every` (seule la présence du paramètre est vérifiée) ; le comportement du clic sur un point Plotly (seule la signature `on_select` est vérifiée) ; `AppTest` avec `st.navigation` et les fragments ; l'affichage de tableaux de plus de 10 000 lignes ; WAL sur Windows et sur un disque réseau ; la création d'un processus `worker` sous Windows.

## 1. Architecture générale

```mermaid
flowchart LR
  U[Browser] <--> UI[Streamlit UI process]
  UI -->|reads, validated by Pydantic| Q[storage/queries]
  Q --> DB[(app.db SQLite, WAL)]
  UI -->|start / resume| SVC[ScanService]
  SVC -->|spawn subprocess| W[Worker process: LangGraph run]
  W -->|stage results, events, heartbeat| DB
  W -->|checkpoints| CP[(checkpoints.db)]
  W --> T[tools: OSV, NVD, GHSA, Grype, Syft, LLM client]
```

**Règles structurantes**

1. **Le dashboard n'exécute jamais le graphe dans son processus.** Un scan est un sous-processus (`python -m agenticsbom.worker ...`). Raisons : le script Streamlit est relancé à chaque interaction, un scan survit à un rafraîchissement du navigateur, et un plantage du worker ne tue pas l'interface. *(Alternative « thread » non testée.)*
2. **Le dashboard ne contient aucun client LLM.** Aucune action de l'interface ne peut déclencher un appel LLM, donc aucun appel payant et aucune dépendance de l'interface à un fournisseur.
3. **Lecture seule sur les résultats ; trois écritures seulement** : création d'un scan (statut `QUEUED`), décisions de revue, demande d'annulation (avancé).
4. **Streamlit ↔ SQLite par une couche `queries`** qui renvoie les **contrats Pydantic** (revalidés à la lecture) ou de petits objets de vue calculés. Aucune page ne manipule de dict brut.
5. **Persistance par étape** : le worker écrit le SBOM dès la fin de A1, les vulnérabilités dès la fin de A2, etc. Les pages peuvent donc afficher des résultats partiels pendant l'exécution.
6. **Développement sur base de fixtures** : une base de scans synthétiques générée depuis les contrats (complet, partiel, données insuffisantes, échec, en cours, attente de revue, zéro vulnérabilité, `llm_mode=off`, gros graphe) permet de construire et tester le dashboard avant que les agents n'existent, et sert de mode démonstration de secours.

## 2. Vocabulaire d'affichage (point 10)

Défini une seule fois dans `viewmodels/labels.py` ; **aucune page n'invente son propre libellé**. Chaque statut a un texte, une icône et une infobulle : jamais la couleur seule. **Aucun vert dans les colonnes de sécurité** (le vert suggère « sûr »). Les statuts opérationnels n'utilisent pas non plus de vert.

| Contrat | Libellé UI | Infobulle (extrait) |
|---|---|---|
| `REACHABLE` | Reachable | Evidence of a relevant usage path. Analysis level shown next to it. |
| `POTENTIALLY_USED` | Potentially used | Package is imported or used. Call of the vulnerable function not established. |
| `NOT_DEMONSTRATED` | Not demonstrated | No relevant path was demonstrated in the analyzed scope. **This is not proof of safety.** |
| `UNKNOWN` | Unknown | Insufficient data to conclude. Reasons listed. |
| *(pas de finding)* | Not analyzed | Reachability analysis was not run for this vulnerability. |
| `RiskPriority.UNKNOWN` ou absence d'item | Not computed | Priority could not be computed from available data. |
| `kev is None` | No data | KEV catalog was unavailable. **Different from "Not listed".** |
| `kev.listed == False` | Not listed | Catalog consulted, vulnerability absent. |
| `epss is None` | No data | |
| `upstream_origin is None` | Origin unknown | |

**Interdits** : les mots « Safe », « Not affected », « Ignored », « Resolved », « Clean » pour un statut d'atteignabilité ou de vulnérabilité. Le mapping VEX n'apparaît que sur la page Exports (`to_vex_state` : `NOT_DEMONSTRATED` donne `in_triage`).

**Les lignes `NOT_DEMONSTRATED` et `UNKNOWN` sont visibles par défaut.** Un masquage est une action explicite de l'utilisateur, libellée « Hide (not proof of safety) », avec un compteur « N hidden ».

## 3. KPI et formules (point 3)

**Pas de score de sécurité global**, par choix : il donnerait une fausse précision. Sévérité (descriptive) et priorité de risque (contextuelle, moteur de risque) restent deux notions séparées, dans des colonnes séparées.

**Convention de sévérité** (dérivée, non stockée dans les contrats) : parmi les scores CVSS v3.0, v3.1 et v4.0, prendre le **maximum** ; sinon le maximum des scores v2 avec l'étiquette « v2 only » ; sinon `UNRATED`. Seuils : 0,1 à 3,9 Low ; 4,0 à 6,9 Medium ; 7,0 à 8,9 High ; 9,0 à 10,0 Critical. Tous les scores restent visibles dans le détail avec leur source.

| KPI | Formule | Champs source | Données manquantes |
|---|---|---|---|
| Components | `quality.n_components` | `SBOMQualityReport` | page « Not available yet » |
| Direct / Transitive / Unknown type | `n_direct`, `n_transitive`, `n_unknown_dependency_type` | idem | |
| Exact versions | `n_exact_versions / n_components`, affiché « x of y » | idem | |
| SBOM quality | `quality.status` + `justification` | idem | |
| Unique advisories | `count(distinct vuln_id)` | `Vulnerability` | |
| Vulnerable components | `count(distinct purl)` | idem | |
| Findings | `count(vuln_id, purl)` | idem | |
| Severity distribution | comptage par palier de la convention ci-dessus | `cvss` | `UNRATED` compté à part |
| KEV listed | `count(kev.listed == True)` ; « No data » si `kev is None` pour tous | `KEVData` | jamais 0 si aucune donnée |
| Reachability distribution | comptage par statut, plus « Not analyzed » ; **jamais fusionnés** | `ReachabilityFinding` | |
| Function-level coverage | findings `FUNCTION_LEVEL` avec symbole `VALIDATED` / total des findings | `candidates`, `level` | |
| Unknown rate | findings `UNKNOWN` / total des findings analysés | | |
| Source coverage | « k of n advisory/scanner sources OK » ; enrichissements (EPSS, KEV) affichés **séparément** | `SourceAvailability` | |
| Databases returned / known origins | `databases_returned`, `independent_origins_known` | `Vulnerability` | libellés neutres, jamais « confirmations » |
| Remediation | items par `strategy`, avec correctif, `NO_FIX_AVAILABLE`, validation humaine en attente | `RemediationItem` | |
| Risk priority distribution | comptage par `risk_priority` | idem | « Not computed » si aucun item |
| Quick wins | par `(purl, recommended_version)` : nombre de `vuln_id` distincts corrigés, tri décroissant | idem | |
| Run metrics | durée, appels API, accès au cache, tokens, `llm_mode` | `counters`, `RunConfig` | |

**Texte du cas « zéro vulnérabilité »** : si `no_vulnerability_found_is_conclusive` est vrai : « No known vulnerability found in the covered sources. » Sinon : « No vulnerability found, **not conclusive**: coverage is partial. » Cette règle s'applique à toutes les pages.

**Tendance entre scans (avancé)** : clé `(vuln_id, purl)` ; catégories New, Persisting, No longer reported ; **jamais « Fixed »** si la couverture diffère entre les deux scans, avec un avertissement.

## 4. États d'un scan (point 9)

`RunStatus` (étape 7) : `RUNNING`, `WAITING_HUMAN`, `COMPLETED`, `COMPLETED_PARTIAL`, `STOPPED_INSUFFICIENT_DATA`, `FAILED`. **Ajouts proposés pour le contrat `RunStatus`, non encore créé donc sans impact sur l'existant : `QUEUED`, `CANCELLED`.** État dérivé à l'affichage, non stocké : **`STALE`** (`RUNNING` avec battement de cœur trop ancien : « Worker not responding »).

| État | Bandeau | Pages | Actions |
|---|---|---|---|
| `QUEUED` | Waiting to start | Scans, Audit Trail | Cancel (avancé) |
| `RUNNING` | Stage en cours, rafraîchissement automatique (fragment) | résultats disponibles étape par étape ; le reste « Not available yet (stage X pending) » | Cancel (avancé) |
| `WAITING_HUMAN` | N items need review | toutes en lecture ; Review actif | Submit review |
| `COMPLETED` | Completed in `durée` | toutes | exports |
| `COMPLETED_PARTIAL` | Completed with limitations, **motifs listés** (sources en échec, SBOM non `COMPLETE`, erreurs de nœud, `UNKNOWN` dû à une erreur) | toutes, avec pastille « Partial coverage » sur chaque page | exports, marqués partiels |
| `STOPPED_INSUFFICIENT_DATA` | Not enough data to build an inventory + cause | Scans, SBOM & Coverage, Audit Trail ; les autres : « No analysis performed » | relancer |
| `FAILED` | Scan failed + dernier nœud + erreur nettoyée | pages des étapes terminées, résultats partiels conservés | relancer, voir les traces |
| `STALE` | Worker not responding | comme `RUNNING`, lecture seule | relancer la reprise |
| Schéma incompatible | « Scan stored with an older data format » | Scans, Audit Trail seulement | aucun crash |

## 5. Pages (points 2, 4, 14)

Navigation par `st.navigation`. Ordre et niveau de maturité :

| # | Page | Niveau |
|---|---|---|
| 1 | Scans | MVP |
| 2 | Overview | MVP |
| 3 | SBOM & Coverage | MVP |
| 4 | Vulnerabilities | MVP |
| 5 | Reachability | MVP |
| 6 | Dependency Graph | MVP |
| 7 | Remediation | MVP |
| 8 | Reports & Exports | MVP |
| 9 | Audit Trail | MVP |
| 10 | Review | MVP tardif |
| 11 | Compare Scans, Evaluation (A/B/C), Settings | Avancé |

### 5.1 Scans (accueil)

| | |
|---|---|
| Objectif | Lancer, retrouver et sélectionner un scan |
| Entrée | table `scans`, `RunConfig` *(à créer)*, `RunStatus` *(à créer)* |
| Composants | formulaire « New scan », table des scans, bouton « Load demo scan » |
| Filtres | statut, cible, période |
| Actions | créer un scan, ouvrir un scan (met `scan` dans `st.query_params`), recharger un scan interrompu |
| Contrats | `AnalysisTarget`, `RunConfig` |
| Erreurs | chemin invalide ou hors des racines autorisées ; fichier trop gros ou nom non autorisé ; scan à schéma incompatible (ligne grisée, pas de crash) |

**Formulaire** (validé côté serveur) : cible *Directory* (chemin local sous `ALLOWED_SCAN_ROOTS`) ou *Dependency file* (téléversement d'un fichier de la liste autorisée : `requirements.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pyproject.toml`, `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, limite de taille à fixer) ; `llm_mode` : **Off par défaut**, Cloud, Local ; sources activées ; « Function-level analysis » ; « Interactive review » (désactivé par défaut). Téléversement ZIP et cible Docker : avancés (protection zip-slip et archive bombe à concevoir avant).

```
┌ AgenticSBOM ─────────────────────────────────────────────────────────┐
│ Scans                                              [Load demo scan]  │
│ ┌ New scan ────────────────────────────────────────────────────────┐ │
│ │ Target ( ) Directory  ( ) Dependency file     Path [D:\...      ] │ │
│ │ LLM mode [Off ▾]   [x] OSV [x] GHSA [x] NVD [x] Grype             │ │
│ │ [ ] Function-level analysis   [ ] Interactive review  [Start scan]│ │
│ └──────────────────────────────────────────────────────────────────┘ │
│ Status [All ▾]  Target [____]                                         │
│ ID        Target        Started      Status             SBOM   Open   │
│ s-0042    demo-app      12:03   ◐ Completed (partial)   PARTIAL [→]   │
│ s-0041    api-gw        11:40   ● Failed                 –      [→]   │
└──────────────────────────────────────────────────────────────────────┘
```

### 5.2 Overview

| | |
|---|---|
| Objectif | Comprendre un scan en 30 secondes, avec ses limites |
| Entrée | tous les contrats du scan, comptés par `queries/overview.py` |
| Composants | bandeau d'état (§4), rangées de KPI, 3 graphiques (sévérité, atteignabilité, priorité), « Top updates (quick wins) », encart « Read this first » |
| Indicateurs | §3 |
| Filtres | aucun (vue du scan entier) |
| Actions | cliquer une tuile ouvre la page concernée avec le filtre appliqué ; « Open Audit Trail » |
| Contrats | `SBOMQualityReport`, `VulnerabilityResult`, `ReachabilityFinding`, `RemediationItem`, `SourceAvailability` |
| Erreurs | étape non terminée : tuile « Not available yet » ; zéro vulnérabilité : texte du §3 |

```
┌ Overview · s-0042 · demo-app ─────────────────────────────────────────┐
│ ◐ Completed with limitations: NVD rate limited · SBOM PARTIAL (3 versions unknown) │
│ [Components 214] [Direct 18] [Transitive 196] [Exact versions 211 of 214]          │
│ [Unique advisories 23] [Vulnerable components 15] [KEV listed 1]                   │
│ Severity ▇ Critical 2 ▇ High 7 ▇ Medium 10 ▇ Low 3 ▇ Unrated 1                     │
│ Reachability  Reachable 2 · Potentially used 6 · Not demonstrated 10 · Unknown 4 · Not analyzed 1 │
│ Function-level coverage 3 of 23   Unknown rate 4 of 22                              │
│ Sources: 3 of 4 OK (NVD rate limited)   Enrichment: EPSS OK · KEV No data           │
│ Top updates: pyyaml→5.4 fixes 3 · lodash→4.17.21 fixes 2                            │
│ ⓘ Not demonstrated is not proof of safety. Sources overlap: not independent confirmations. │
└─────────────────────────────────────────────────────────────────────────┘
```

### 5.3 SBOM & Coverage

| | |
|---|---|
| Objectif | Montrer ce qui a été inventorié, et ce qui ne l'a pas été |
| Entrée | `SBOMResult`, `SBOMQualityReport`, `AnalysisTarget`, `SourceAvailability` |
| Composants | carte qualité (statut + justification), compteurs, fichiers détectés / manquants, `completeness_evidence`, `limitations`, journal de résolution, table des composants, table de disponibilité des sources |
| Indicateurs | composants, directs, transitifs, inconnus, versions exactes, provenance incertaine, sources OK |
| Filtres | écosystème, type de dépendance, scope, version exacte (oui/non), provenance incertaine |
| Actions | ouvrir un composant dans le graphe ; voir ses vulnérabilités ; copier un PURL |
| Contrats | `Component`, `SBOMQualityReport`, `SBOMResult`, `SourceAvailability`, `AnalysisTarget` |
| Erreurs | `INSUFFICIENT_DATA` : bandeau + limitations, table vide avec explication ; cycles reconnus : encart « Dependency cycle acknowledged » |

```
┌ SBOM & Coverage ──────────────────────────────────────────────────────┐
│ SBOM quality: ◐ PARTIAL — 3 versions could not be resolved             │
│ Target: Directory D:\proj  Lockfile: yes  Evidence: poetry.lock parsed  │
│ Files detected [poetry.lock] [pyproject.toml]   Missing [package-lock.json] │
│ Limitations ▸ …              Resolution log ▸ …                          │
│ Components  Ecosystem[All▾] Type[All▾] Scope[All▾] Exact[All▾]          │
│ PURL                    Version  Exact  Type        Scope    Depth       │
│ pkg:pypi/pyyaml@5.3     5.3      yes    Direct      Runtime  1           │
│ pkg:pypi/foo            –        no     Transitive  Unknown  2           │
│ Source availability: OSV OK · GHSA OK · GRYPE OK · NVD Rate limited (HTTP 429) · EPSS OK · KEV Unavailable │
└─────────────────────────────────────────────────────────────────────────┘
```

### 5.4 Vulnerabilities

| | |
|---|---|
| Objectif | Explorer chaque vulnérabilité avec sa provenance complète |
| Entrée | `VulnerabilityResult` joint à `ReachabilityFinding` et `RemediationItem` (jointures en lecture par `(vuln_id, purl)`) |
| Composants | table maître avec sélection de ligne ; panneau de détail |
| Indicateurs | totaux filtrés, répartition par sévérité |
| Filtres | sévérité, paquet, écosystème, source, niveau de vérification, KEV, statut d'atteignabilité, type de dépendance, scope, « has fix », « has contradictions », « CPE needs verification » ; combinés en **ET** |
| Actions | sélectionner une ligne, « Open in graph », « Open reachability evidence », « Open remediation », exporter la vue filtrée en CSV |
| Contrats | `Vulnerability`, `SourceRecord`, `AffectedRange`, `VersionEvent`, `FixedVersion`, `CVSSScore`, `EPSSData`, `KEVData`, `CPEMatch`, `Contradiction`, `VersionCheck` |
| Erreurs | aucun résultat ; jointure sans finding : « Not analyzed » ; scores absents : « No data » |

**Colonnes** : Advisory (CVE/GHSA/OSV) · Package@version · Ecosystem · Type · Scope · Severity (score max + version CVSS) · KEV · EPSS · Fixed version(s) · Verification · Sources (« 3 returned · 1 known origin ») · Reachability · Priority.

**Détail** : identifiants et alias ; table de provenance (source, `advisory_id`, `upstream_origin` ou « Origin unknown », `retrieved_at`, références) ; **tous** les scores CVSS avec source ; EPSS et KEV avec date de récupération ; plages affectées (événements dans l'ordre, type de plage) ; versions corrigées avec provenance ; `version_check` (méthode, détail) ; correspondances CPE avec statut ; contradictions ; `missing_info`.

```
┌ Vulnerabilities ─────────── Severity[All▾] Package[___] KEV[All▾] Reach[All▾] ┐
│ Advisory        Package        Sev        KEV      Fix    Reachability  Priority │
│ CVE-2020-14343  pyyaml@5.3     9.8 Crit.  No data  5.4    ▲ Reachable   Critical │
│ GHSA-xxxx-…     lodash@4.17.20 7.4 High   Not listed 4.17.21 ◔ Not demonstrated  High │
│ ─ Detail: CVE-2020-14343 ────────────────────────────────────────────────── │
│ Sources: 3 returned · 1 known origin (GHSA) · 1 origin unknown (Grype)       │
│ CVSS: 9.8 v3.1 (NVD) · 9.3 v4.0 (GHSA)   EPSS 0.50 (2026-12-07)   KEV No data │
│ Ranges [ECOSYSTEM] introduced 0 → fixed 5.4   Version check: AFFECTED (pep440) │
│ [Open in graph] [Reachability evidence] [Remediation]                          │
└────────────────────────────────────────────────────────────────────────────────┘
```

### 5.5 Reachability

| | |
|---|---|
| Objectif | Expliquer pourquoi une vulnérabilité est (ou n'est pas) démontrée atteignable |
| Entrée | `ReachabilityFinding` |
| Composants | table maître ; détail : preuves, chemins, candidats de symboles, limites, périmètre analysé |
| Indicateurs | comptage par statut et par niveau, function-level coverage, unknown rate |
| Filtres | statut, niveau (`PACKAGE_LEVEL` / `FUNCTION_LEVEL`), type de dépendance, confiance, `llm_assisted`, « has validated symbol » |
| Actions | « Show path in graph », ouvrir la vulnérabilité, copier un chemin |
| Contrats | `ReachabilityFinding`, `Evidence`, `SymbolCandidate`, `SymbolChecks` |
| Erreurs | aucun finding : « Reachability analysis not run » ; preuve sans fichier accessible : afficher le chemin et l'extrait seulement |

**Règle d'affichage** : le niveau d'analyse est **toujours** affiché à côté du statut (« Not demonstrated · PACKAGE_LEVEL »). Les candidats rejetés restent visibles avec leur raison. Les extraits de code et les citations sont affichés en **texte inerte**, jamais en markdown.

```
┌ Reachability ──── Status[All▾] Level[All▾] Type[All▾] LLM-assisted[All▾] ─┐
│ Vuln            Package   Type     Status               Level    Conf.    │
│ CVE-2020-14343  pyyaml    Direct   ▲ Reachable          FUNCTION HIGH     │
│ GHSA-xxxx-…     lodash    Transit. ◔ Not demonstrated   PACKAGE  LOW      │
│ ─ Detail ────────────────────────────────────────────────────────────── │
│ Path: root → app-core@1.0 → pyyaml@5.3                                   │
│ Evidence: IMPORT app/main.py:3 · CALL app/load.py:17 `yaml.load(` …       │
│ Symbol c1 yaml.load  VALIDATED  exists ✔ (ast)  linked ✔ (fix diff)       │
│ Rejected c2 yaml.unsafe_load — not found in installed package             │
│ Analyzed scope: src/ · Limitations: dynamic calls and reflection not covered │
│ Confidence LOW: "Only package-level data is available."                    │
└────────────────────────────────────────────────────────────────────────────┘
```

### 5.6 Dependency Graph (point 5)

| | |
|---|---|
| Objectif | Voir où se trouvent les composants vulnérables et par quels chemins ils sont atteints |
| Entrée | `SBOMResult.components` et `edges` (le parent spécial `root` désigne l'application), `ReachabilityFinding.dependency_paths`, statuts joints |
| Composants | graphe Plotly en couches ; panneau latéral du composant ; légende ; bascule « Show as table » |
| Indicateurs | nœuds et arêtes affichés / totaux, nombre de nœuds masqués |
| Filtres | mode, scope (masquer dev), profondeur, écosystème, statut d'atteignabilité, recherche par nom |
| Actions | cliquer un nœud ou le choisir dans un sélecteur ; « Highlight paths of this finding » ; « List vulnerabilities of this component » |
| Contrats | `Component`, `SBOMResult`, `ReachabilityFinding`, `Vulnerability` |
| Erreurs | graphe trop gros : message et mode filtré imposé ; cycle reconnu : encart ; aucun composant : état vide |

**Choix technique** : **Plotly** (maintenu : 7.2.0) avec `on_select`, plutôt que `pyvis` ou `streamlit-agraph` (non publiés depuis 2023). Le clic n'est **jamais le seul moyen** de sélection : un sélecteur de composant et la recherche font la même chose (accessibilité, et le comportement du clic n'est pas vérifié). `pyvis` reste une option expérimentale.

**Mise en page** : fonction pure `graph_model.py`, testable sans Streamlit : ordonnée = `depth` (racine à 0), abscisse = ordre dans la couche par barycentre ; pour un graphe avec cycle reconnu, couches par parcours en largeur depuis la racine.

**Mode par défaut : « Vulnerable paths only »** = composants portant au moins un finding, plus leurs ancêtres jusqu'à `root`. Il garde le graphe lisible. « Full graph » est plafonné (seuil à calibrer, 300 nœuds au départ) avec avertissement.

| Encodage | Valeur |
|---|---|
| Couleur de remplissage | **pire statut** parmi les vulnérabilités du nœud, ordre : Reachable > Potentially used > Unknown > Not demonstrated > Not analyzed ; **sans vulnérabilité connue : gris neutre, jamais vert** |
| Forme | Direct = carré, Transitive = cercle, Unknown type = losange |
| Opacité réduite | scope développement |
| Taille | nombre de vulnérabilités (plafonné) |
| Info-bulle | `name@version`, type, scope, nombre de vulnérabilités, pire statut |

La légende contient : « Grey = no known vulnerability in covered sources. **Not a safety claim.** »

```
┌ Dependency Graph ── Mode[Vulnerable paths only ▾] Scope[Hide dev] Search[____] ┐
│ Showing 9 of 214 nodes · 0 hidden by filters                                   │
│ depth 0     ◇ root                                                              │
│              │                                                                  │
│ depth 1   ■ app-core ────────────■ lodash(◔)                                    │
│              │                                                                  │
│ depth 2   ● pyyaml(▲)                                                           │
│ Legend: ▲ Reachable ◔ Not demonstrated … grey = none known (not a safety claim) │
│ Selected: pyyaml@5.3 — Direct? No (Transitive via app-core) · 1 vuln [List] [Highlight paths] │
└─────────────────────────────────────────────────────────────────────────────────┘
```

### 5.7 Remediation

| | |
|---|---|
| Objectif | Décider quoi mettre à jour, dans quel ordre, avec quel risque |
| Entrée | `RemediationItem`, `PriorityInputs` |
| Composants | table du plan ; panneau « Quick wins » ; détail de l'item |
| Indicateurs | items par stratégie, correctifs disponibles, `NO_FIX_AVAILABLE`, validations en attente |
| Filtres | priorité, stratégie, type de mise à jour, validation humaine en attente, type de dépendance, scope |
| Actions | copier la commande, ouvrir la vulnérabilité ou le graphe, exporter le plan |
| Contrats | `RemediationItem`, `RemediationOption`, `PriorityInputs` |
| Erreurs | A4 non exécuté : « Remediation not planned » ; `NO_FIX_AVAILABLE` : explication et validation humaine |

**Colonnes** : Vulnerability · Package · Current → Recommended · Update type · Strategy · **Priority** (moteur de risque) · **Difficulty** · Fix verified · Constraints verified · Human validation · Commands. Les commandes sont affichées dans un bloc de texte en **copie seule**, avec la mention « Proposed command. Not executed by AgenticSBOM. » La règle de priorité (`priority_rule`) et ses entrées (`PriorityInputs`) sont visibles pour que la priorité soit auditable. Un item « fix unverified » (`fix_verified` vide) est marqué « Needs verification ».

```
┌ Remediation ─ Priority[All▾] Strategy[All▾] [x] Human validation pending ──┐
│ Quick wins: pyyaml→5.4 fixes 3 vulns · lodash→4.17.21 fixes 2              │
│ Vuln            Change             Type   Priority  Difficulty  Verified    │
│ CVE-2020-14343  pyyaml 5.3→5.4     MINOR  Critical  Low         fix ✔ constr. ✔ │
│ GHSA-xxxx-…     express 4.17→5.0   MAJOR  High      High        fix ✔ constr. ?  ⚑ │
│ ─ Detail ──────────────────────────────────────────────────────────────── │
│ Rule R-REACHABLE-HIGH · inputs: CVSS 9.8 · EPSS 0.50 · Reachable · Runtime  │
│ $ pip install pyyaml==5.4      (proposed command — not executed)  [Copy]    │
│ Tests: run the full test suite and a dependency-specific smoke test         │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 5.8 Reports & Exports (point 11)

| | |
|---|---|
| Objectif | Télécharger les livrables, voir d'où viennent les chiffres |
| Entrée | table `artifacts`, `FactSheet`, `A5Section` |
| Composants | matrice des exports ; aperçu des sections du récit avec étiquette de provenance ; table des faits |
| Filtres | aucun |
| Actions | télécharger, copier le hachage SHA-256 |
| Contrats | `FactSheet`, `ReportFact`, `A5Section` (`generated_by`), `SBOMResult` |
| Erreurs | artefact absent : bouton désactivé avec la raison |

| Export | Source | Niveau | Règle |
|---|---|---|---|
| PDF report | nœud `a5_export` | MVP | Récit en **français** (contrat `text_fr`). Première page : état de couverture et limites. |
| JSON | tous les contrats du scan, avec `schema_version` et un champ `coverage` | MVP | Reconstructible depuis la base ; revalidable par les contrats |
| CycloneDX SBOM | fichier produit par A1 | MVP | Identique au fichier de l'agent (SHA-256 affiché) |
| Remediation plan | `RemediationItem` | MVP | CSV et JSON ; commandes en texte |
| CycloneDX VEX | `to_vex_state` | Avancé | `NOT_DEMONSTRATED` donne `in_triage`, jamais `not_affected` ; validé contre la spécification avant offre |

Un scan partiel produit des exports **marqués partiels** dans le fichier lui-même. Chaque section du récit affiche « Generated by: TEMPLATE » ou « LLM ». La table des faits indique la `source_ref` de chaque chiffre.

```
┌ Reports & Exports ───────────────────────────────────────────────────────┐
│ ◐ This scan is partial: exports carry a coverage flag.                    │
│ PDF report (narrative in French)  [Download]   sha256 3fa9…                │
│ JSON  [Download]   CycloneDX SBOM [Download]   Remediation plan [CSV][JSON] │
│ CycloneDX VEX  — not available (advanced)                                  │
│ Narrative sections: executive_summary  TEMPLATE · limitations  TEMPLATE    │
│ Facts ▸ n_vulns = 23  (source: vulnerabilities.count_distinct)             │
└────────────────────────────────────────────────────────────────────────────┘
```

### 5.9 Audit Trail

| | |
|---|---|
| Objectif | Rendre le scan traçable et reproductible |
| Entrée | `TraceEvent`, `NodeError`, `counters`, `RunConfig` *(contrats à créer)*, versions d'outils et de prompts |
| Composants | chronologie des nœuds, table des erreurs, compteurs, configuration, dates de récupération des données |
| Indicateurs | durée par nœud, appels API par source, accès au cache, tokens entrée et sortie, `llm_mode`, modèle utilisé |
| Filtres | nœud, gravité, catégorie d'erreur |
| Actions | télécharger les traces |
| Contrats | contrats de suivi de l'étape 7 |
| Erreurs | aucune trace : « No events recorded » |

**C'est ici que s'affiche « décidé par code ou par LLM »** pour chaque nœud, car les contrats `A1Decision` et `A4Choice` ne portent pas cette information (voir §7.3). Les erreurs sont nettoyées : aucun secret, aucun chemin de clé.

```
┌ Audit Trail ─ Node[All▾] Severity[All▾] ────────────────────────────────┐
│ 12:03:01 a1_detect       ok    code                                      │
│ 12:03:04 a2_query_source OSV   ok  calls 1  cache 0                      │
│ 12:03:07 a2_query_source NVD   RATE_LIMITED  retries 3                   │
│ 12:03:30 a3_analyze_vuln       ok  code  llm_used=false                  │
│ Counters: API calls OSV 1 · NVD 14 · cache hits 9 · tokens in/out 0/0     │
│ Config: llm_mode=off · function_level=true · interactive=false            │
└──────────────────────────────────────────────────────────────────────────┘
```

### 5.10 Review (MVP tardif)

| | |
|---|---|
| Objectif | Traiter les éléments qui demandent une validation humaine |
| Entrée | `review_queue` (`ReviewItem`), `RemediationItem`, `ReachabilityFinding` |
| Composants | file d'attente avec contexte, choix de décision, note |
| Actions | `ACKNOWLEDGED`, `APPROVED`, `REJECTED`, note ; « Submit review » écrit les décisions puis lance la reprise du worker |
| Contrats | `HumanDecision`, `ReviewItem` *(à créer)* |
| Erreurs | scan non interactif : file en lecture seule, « Review was not requested » ; scan non en `WAITING_HUMAN` : formulaire désactivé |

**Une décision humaine ne modifie jamais un statut d'atteignabilité** : elle fixe seulement un statut de revue, affiché à côté du statut automatique.

```
┌ Review · 3 items ───────────────────────────────────────────────────────┐
│ #1 Remediation — express 4.17 → 5.0 (MAJOR)  ⚑ major version change      │
│    ( ) Acknowledge  ( ) Approve  ( ) Reject   Note [___________]          │
│ #2 Reachability — GHSA-xxxx-… Unknown (no validated symbol)               │
│    ( ) Acknowledge   Note [___]            [Submit review]                │
└───────────────────────────────────────────────────────────────────────────┘
```

### 5.11 Pages avancées (non détaillées ici)

**Compare Scans** (tendances §3), **Evaluation** (résultats A/B/C : rappel sur REACHABLE, proportion d'UNKNOWN, couverture fonction, temps, tokens ; données issues du protocole d'évaluation, pas du scan courant), **Settings** (présence des clés « configured / not configured », jamais les valeurs ; mode LLM par défaut).

## 6. Interactions entre pages (point 6)

- **Liens profonds** par `st.query_params` : `?scan=<id>&page=vulns&vuln=<id>&purl=<purl>`. Un rafraîchissement ou un lien partagé restaure la sélection.
- **État de session** (`st.session_state`) avec clés préfixées : `scan_id`, `filters.vulns`, `filters.reach`, `selection.finding`, `graph.focus`.
- Chaînes de navigation :
  - Tuile KPI de l'Overview → page filtrée correspondante.
  - Vulnérabilité → « Open in graph » (graphe centré sur le composant, chemins surlignés), « Reachability evidence », « Remediation ».
  - Nœud du graphe → panneau → « List vulnerabilities of this component ».
  - Finding → « Show path in graph » (surligne `dependency_paths`).
  - Item de remédiation → liste des vulnérabilités corrigées par cette mise à jour.
  - Bandeau de couverture → SBOM & Coverage ou Audit Trail.
- Un changement de scan réinitialise les filtres et les sélections.

## 7. Données par page et contrats (point 7)

### 7.1 Matrice

| Page | Contrats lus | Calculs de vue (dans `viewmodels/`, hors contrats) |
|---|---|---|
| Scans | `AnalysisTarget`, `RunConfig` *(à créer)*, `RunStatus` *(à créer)* | état dérivé `STALE` |
| Overview | `SBOMQualityReport`, `VulnerabilityResult`, `ReachabilityFinding`, `RemediationItem`, `SourceAvailability` | paliers de sévérité, KPI, quick wins |
| SBOM & Coverage | `SBOMResult`, `Component`, `SBOMQualityReport`, `SourceAvailability` | – |
| Vulnerabilities | `Vulnerability` et sous-modèles, jointure avec `ReachabilityFinding` et `RemediationItem` | sévérité, libellés |
| Reachability | `ReachabilityFinding`, `Evidence`, `SymbolCandidate`, `SymbolChecks` | pire statut, chemins en texte |
| Dependency Graph | `SBOMResult`, `ReachabilityFinding`, `Vulnerability` | sous-graphe vulnérable, mise en page en couches |
| Remediation | `RemediationItem`, `RemediationOption`, `PriorityInputs` | quick wins |
| Reports & Exports | `FactSheet`, `ReportFact`, `A5Section` | – |
| Audit Trail | contrats de suivi *(à créer)* | – |
| Review | `ReviewItem`, `HumanDecision` *(à créer)* | – |

### 7.2 Stockage (esquisse, à détailler à l'étape 11)

Chaque objet est stocké en **JSON complet (le dump Pydantic)** plus quelques colonnes indexées **dérivées** (sévérité, statut, priorité, `purl`) servant aux filtres SQL. Le JSON est la source de vérité ; les colonnes se reconstruisent. Tables : `scans`, `components`, `edges`, `vulnerabilities`, `source_availability`, `findings`, `remediation_items`, `review_decisions`, `events`, `errors`, `facts`, `sections`, `artifacts`. Une colonne `schema_version` par scan : si la revalidation échoue, la page affiche l'état « incompatible schema » au lieu d'une trace d'erreur. Mode **WAL** et délai d'attente de verrou à régler ; la base reste sur un **disque local** (D:), pas sur un lecteur réseau.

### 7.3 Écarts identifiés, et décision de ne rien modifier

| Écart | Conséquence | Décision |
|---|---|---|
| Aucun champ de résumé ou de titre d'avis dans `SourceRecord` | Le détail n'affiche que identifiants, références et plages | **MVP : pas de modification.** Un champ `summary` optionnel (texte non fiable, longueur bornée) pourra être ajouté plus tard, avec justification |
| `A1Decision` et `A4Choice` ne disent pas si le LLM a décidé | Impossible de l'afficher dans les pages métier | Information portée par `TraceEvent` (Audit Trail) |
| La sévérité n'est pas dans `Vulnerability` | KPI de sévérité | **Convention dérivée documentée (§3)**, pas de champ stocké |
| `RunStatus`, `RunConfig`, `TraceEvent`, `NodeError`, `HumanDecision`, `ReviewItem` n'existent pas | Pages 1, 9 et 10 | Contrats prévus à l'étape 7, à créer avec leurs tests ; `QUEUED` et `CANCELLED` ajoutés au projet de `RunStatus` |

## 8. Communication Streamlit ↔ LangGraph ↔ SQLite (point 8)

```mermaid
sequenceDiagram
  participant U as Browser
  participant S as Streamlit
  participant DB as app.db (WAL)
  participant W as Worker (LangGraph)
  participant C as checkpoints.db
  U->>S: Start scan
  S->>DB: INSERT scan (QUEUED)
  S->>W: spawn worker(scan_id)
  W->>DB: RUNNING + heartbeat
  loop each stage
    W->>C: checkpoint
    W->>DB: stage results + events
  end
  S->>DB: poll every few seconds (fragment)
  W->>DB: WAITING_HUMAN + review queue
  U->>S: decisions
  S->>DB: INSERT review_decisions
  S->>W: spawn worker(resume, scan_id)
  W->>C: load checkpoint, resume
  W->>DB: final results and status
```

- **Rafraîchissement** : un fragment avec `run_every` relit l'état et les événements ; seul le fragment est rejoué. Le rythme est à calibrer.
- **Cache** : `st.cache_resource` pour le moteur de base ; `st.cache_data` indexé sur `(scan_id, version_du_scan)` pour les KPI. Un scan terminé est immuable donc mis en cache durablement ; un scan en cours est invalidé à chaque étape.
- **Battement de cœur** : colonne `last_heartbeat` mise à jour par le worker ; au-delà d'un seuil à calibrer, l'état `STALE` s'affiche.
- **Reprise** : la décision humaine part de la base (`review_decisions`), pas du navigateur. Le worker de reprise la lit et l'envoie à `Command(resume=...)`.
- **Windows** : lancement du worker avec `sys.executable -m agenticsbom.worker` (non vérifié sous Windows).

**Sécurité de l'interface**
- Contenu non fiable (textes d'avis, extraits de code, citations, noms de paquets) rendu en **texte inerte** (`st.text`, `st.code`), jamais via `st.markdown` : le markdown rendrait liens et images distantes (balises espionnes). Jamais de HTML non échappé.
- Liens d'avis : schéma `http` ou `https` seulement, domaine affiché avant ouverture.
- Téléversement : liste blanche de noms, taille bornée, écriture dans un répertoire temporaire ; ZIP exclu du MVP.
- Chemins de scan : normalisés et limités à `ALLOWED_SCAN_ROOTS`.
- Aucune clé affichée ni journalisée.

## 9. Arborescence (point 12)

Le code vit dans le **paquet** (importable, testable avec pytest, installé en mode éditable) ; `dashboard/app.py` n'est qu'un lanceur.

```
D:\AgenticSBOM\
├── dashboard\
│   └── app.py                       # lanceur: streamlit run dashboard/app.py
├── src\agenticsbom\
│   ├── dashboard\
│   │   ├── main.py                  # set_page_config, st.navigation
│   │   ├── pages\                   # scans.py overview.py coverage.py vulns.py reachability.py
│   │   │                            # graph.py remediation.py exports.py audit.py review.py
│   │   ├── components\              # badges.py kpi_cards.py tables.py filters.py banners.py
│   │   │                            # evidence.py empty_states.py graph_plot.py
│   │   ├── viewmodels\              # labels.py severity.py kpi.py graph_model.py quickwins.py
│   │   ├── state.py                 # clés session_state, query_params
│   │   └── config.py                # ALLOWED_SCAN_ROOTS, seuils
│   ├── storage\
│   │   ├── models.py                # SQLAlchemy
│   │   ├── repositories.py          # écriture (worker)
│   │   └── queries.py               # lecture (UI), renvoie des contrats Pydantic
│   └── worker\
│       ├── __main__.py              # run / resume
│       └── service.py               # ScanService: start, status, resume
└── tests\
    ├── dashboard\                   # AppTest + tests des viewmodels
    └── fixtures\                    # générateur de scans synthétiques
```

## 10. Difficultés techniques, risques et dépendances (point 13)

**Difficultés et risques de cette étape**

- **Modèle de réexécution de Streamlit** : chaque interaction rejoue le script ; sélections et filtres doivent vivre dans `session_state` et `query_params`, sinon ils se perdent.
- **Scan long** : impossible dans le script Streamlit ; d'où le worker. Sa fiabilité sous Windows n'est pas vérifiée.
- **Cohérence base / interface pendant l'écriture** : WAL résout le blocage observé, mais un lecteur peut voir un scan à moitié écrit ; d'où la persistance par étape et un numéro de version par scan.
- **Volume** : tableaux de plusieurs milliers de vulnérabilités ou graphes de plusieurs centaines de nœuds ; pagination SQL et plafonds, seuils à mesurer.
- **Clic sur le graphe** : non vérifié ; sélecteur de secours obligatoire.
- **Tests automatisés partiels** : `AppTest` ne simule ni le clic Plotly ni la temporisation des fragments ; ces comportements restent en recette manuelle.
- **Convention de sévérité** : choix du projet, pouvant différer de l'étiquette d'une base ; les scores d'origine restent visibles.
- **Langues** : l'interface est en anglais mais le récit du rapport est en **français** (contrat `text_fr`) ; affiché tel quel, avec mention « Narrative language: French ». Un récit anglais exigerait un champ supplémentaire (hors périmètre).
- **Contrats futurs** : toute modification d'un schéma rend d'anciens scans illisibles ; d'où `schema_version` et l'état « incompatible ».
- **Contenu non fiable affiché** : un seul `st.markdown` oublié sur un texte d'avis suffit à ouvrir une faille ; à couvrir par un test dédié.
- **Données manquantes** : peu de findings seront au niveau fonction (§ étape 7), l'interface doit rendre l'UNKNOWN lisible et non alarmant.
- **Faux sentiment de sécurité** : le risque principal de l'interface ; traité par le vocabulaire (§2), la règle de visibilité par défaut et l'absence de couleur verte.

**Dépendances à ajouter à `pyproject.toml` à l'implémentation** (versions à fixer après test sous Windows) : `streamlit` (testé ici : 1.68.0), `plotly` (7.2.0), `sqlalchemy` ; `pandas` arrive avec Streamlit. Aucune dépendance de graphe tierce non maintenue.

## 11. Séparation MVP / avancé / expérimental (point 15)

| MVP | Avancé | Expérimental |
|---|---|---|
| Scans, Overview, SBOM & Coverage, Vulnerabilities, Reachability, Dependency Graph (Plotly), Remediation, Reports & Exports (PDF, JSON, CycloneDX SBOM, plan), Audit Trail | Compare Scans, Evaluation (A/B/C), Settings | Graphe `pyvis` |
| Lancement et suivi d'un scan par worker, états §4, `llm_mode` Off par défaut | Export VEX | Assistant « explain this vulnerability » (passerait par le worker) |
| Fixtures et mode démonstration | Annulation d'un scan | Aperçu du PDF dans l'interface |
| Téléversement de fichiers de dépendances | Téléversement ZIP sécurisé, cible Docker | Internationalisation de l'interface |
| Review (MVP tardif) | Lecture du contexte source d'une preuve | |

## 12. Ordre de réalisation

1. Contrats de suivi manquants (`RunConfig`, `RunStatus`, `TraceEvent`, `NodeError`, `HumanDecision`, `ReviewItem`) avec tests.
2. Couche `storage` (modèles, `queries`) et **générateur de fixtures** couvrant tous les états du §4.
3. `viewmodels` purs et testés : libellés, sévérité, KPI, quick wins, mise en page du graphe. Aucun Streamlit nécessaire.
4. Squelette `main.py` et navigation, composants communs (bandeaux, badges, états vides).
5. Pages dans l'ordre : Scans, Overview, SBOM & Coverage, Vulnerabilities, Reachability, Dependency Graph, Remediation, Reports & Exports, Audit Trail, Review.
6. Branchement au vrai worker (`ScanService`), suivi en direct.
7. Recette manuelle (clic graphe, fragments), puis réglage des seuils (pagination, plafond de graphe, battement de cœur).

Tant qu'aucun scan réel n'a été produit, le dashboard reste **PARTIALLY_VALIDATED** au mieux : il aura été testé sur des données synthétiques.

## 13. Critères d'acceptation

**Exactitude des données**
- A1. Chaque KPI de l'Overview est égal à une valeur recalculée indépendamment depuis la base (test automatisé).
- A2. Aucun chiffre affiché ne provient d'autre chose que les contrats ou les viewmodels testés.
- A3. Les compteurs « databases returned » et « known origins » sont affichés sous leurs libellés neutres ; le mot « confirmations » est absent.

**Sécurité de l'interprétation**
- B1. Aucune page n'affiche « Safe », « Not affected », « Ignored », « Resolved » ou « Clean » comme statut d'atteignabilité ou de vulnérabilité (parcours automatisé de toutes les pages et de tous les états).
- B2. Les lignes `NOT_DEMONSTRATED` et `UNKNOWN` sont visibles par défaut ; tout masquage est explicite et compté.
- B3. Zéro vulnérabilité avec couverture partielle affiche « not conclusive ».
- B4. Le niveau d'analyse accompagne chaque statut d'atteignabilité.
- B5. Aucune couleur verte dans les colonnes de sécurité ni dans le graphe ; chaque statut a un texte et une icône.
- B6. `KEV: No data` et `KEV: Not listed` sont distincts ; idem EPSS.

**États**
- C1. Chacun des états du §4 s'affiche avec son bandeau, ses pages disponibles et ses actions désactivées comme prévu (un scénario de fixture par état).
- C2. Un scan dont les données échouent à la revalidation affiche l'état « incompatible schema » sans trace d'erreur.
- C3. Un scan `RUNNING` affiche les résultats déjà écrits et « Not available yet » pour le reste.

**Sans LLM**
- D1. Un scan en `llm_mode=off` s'affiche entièrement ; les sections du récit portent « Generated by: TEMPLATE ».
- D2. Aucun import ni appel LLM dans le paquet `dashboard`.

**Sécurité de l'interface**
- E1. Un texte d'avis contenant balises HTML, lien et image markdown s'affiche comme texte inerte (test dédié).
- E2. Les chemins hors `ALLOWED_SCAN_ROOTS` et les fichiers hors liste blanche sont refusés.
- E3. Aucune clé ni secret dans l'interface, les traces ou les exports.
- E4. Le dashboard n'écrit jamais dans le dépôt analysé ; ses seules écritures en base sont la création de scan, les décisions de revue, et l'annulation (avancé).

**Interactions et graphe**
- F1. Les filtres se combinent en ET ; un lien profond restaure exactement la sélection.
- F2. Le graphe par défaut affiche le sous-graphe vulnérable ; nombres de nœuds et d'arêtes cohérents avec `SBOMResult` ; avertissement au-delà du plafond ; la sélection fonctionne sans clic.
- F3. La légende indique que le gris n'est pas une affirmation de sécurité.

**Exports**
- G1. Le JSON exporté se revalide par les contrats (aller-retour).
- G2. Le SBOM CycloneDX téléchargé a le même SHA-256 que le fichier produit par A1.
- G3. Un scan partiel produit des exports marqués partiels ; le PDF l'indique dès la première page.

**Performance et robustesse** *(seuils à calibrer sur mesures, non inventés ici)*
- H1. L'interface reste réactive pendant qu'un worker s'exécute.
- H2. Une page de table se charge dans un délai défini après mesure sur les fixtures volumineuses.
- H3. Un worker interrompu est signalé `STALE`, et sa reprise est possible.

## 14. Statuts à ajouter à `FEATURES.md`

| Fonctionnalité | Statut |
|---|---|
| Conception du dashboard (ce document) | conception, non implémentée |
| Capacités Streamlit, Plotly, SQLite WAL et AppTest vérifiées par essai jetable (Linux) | PARTIALLY_VALIDATED (non vérifiées sous Windows) |
| Pages, viewmodels, `storage`, worker, fixtures | NOT_SUPPORTED (non implémentés) |
