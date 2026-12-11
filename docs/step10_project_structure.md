# Étape 10 : arborescence et architecture du code

**Statut : conception, plus un test d'architecture déjà écrit et exécuté.** Aucun module nouveau n'est créé par cette étape. Aucun schéma Pydantic n'est modifié.

## 0. Ce qui a été vérifié, et ce qui ne l'a pas été

| Élément | Résultat |
|---|---|
| `tests/architecture/test_import_rules.py` (nouveau) : 43 tests : 4 sur le vrai code et sur la cohérence des règles, et 39 sur des arbres de fichiers synthétiques (**24 fautes volontaires** que chaque règle doit détecter, **15 codes légitimes** qu'elle ne doit pas signaler) | **43 réussis** dans mon environnement (Python 3.12), **259 sur la suite complète**. Non encore exécutés chez vous. |
| Vérification que le test lit bien le vrai code | Le test analyse les 5 fichiers Python existants (aucune violation) ; deux fautes injectées dans une copie (un `import subprocess` dans un service, un import de `tools` depuis `schemas`) sont détectées |
| Limite du test | Il lit les imports écrits dans le code. Les imports dynamiques (`importlib.import_module`, `__import__`) lui échappent |

**Non vérifié** : tout le reste de ce document est de la conception : versions de `httpx`, `sqlalchemy`, `python-dotenv` et d'une bibliothèque CycloneDX non testées ; comportement de `SecretStr` dans les journaux ; lecture de métadonnées d'un environnement tiers (§6.4).

## 1. Principes

1. **Contrats d'abord** : les objets Pydantic sont la seule monnaie d'échange entre couches.
2. **Une porte par effet de bord** : le réseau passe par `tools/http.py`, les processus externes par `tools/runner.py`, les variables d'environnement par `config.py`, l'extraction d'archives par `security/archive.py`. Ce sont des règles du test d'architecture, pas des conseils.
3. **Fonctions pures dans les couches basses** (`services`, `insights`) : testables sans réseau, sans LLM, sans Streamlit.
4. **Injection de dépendances** : les agents reçoivent leurs outils dans un objet `Toolbox` ; en test on injecte des faux. Le câblage réel se fait uniquement dans `worker` et `cli`.
5. **Les tests reflètent l'arborescence** ; les 216 tests existants ne bougent pas.
6. **Tout ce qui est généré va hors du dépôt ou est ignoré par Git** (voir §6.6 pour les emplacements par défaut).

## 2. Couches et règles d'import

```mermaid
flowchart TD
  subgraph L0[Contrats]
    schemas
    runtime
    config
  end
  subgraph L1[Logique pure et sécurité]
    security
    services
    insights
  end
  tools[tools: adaptateurs d'entrées-sorties] --> L1
  agents --> tools
  orchestration --> agents
  storage
  worker[worker, cli: câblage] --> orchestration
  worker --> storage
  worker --> reporting
  reporting --> insights
  reporting --> storage
  dashboard --> insights
  dashboard --> storage
  dashboard -->|service.py seulement| worker
```

| Unité | Peut importer | Rôle |
|---|---|---|
| `schemas` | rien (une exception documentée, voir §5) | contrats métier des agents A1 à A5 |
| `runtime` | `schemas` | contrats d'exécution, ports (interfaces) |
| `config` | rien | réglages et secrets (seule porte vers l'environnement) |
| `security` | `config` | chemins, téléversements, archives, texte non fiable, masquage de secrets |
| `services` | `schemas`, `runtime`, `security` | logique déterministe pure (versions, validateurs, règles) |
| `insights` | `schemas`, `runtime` | KPI, sévérité, quick wins, mise en page du graphe, libellés |
| `tools` | couches basses, `services`, `config` | adaptateurs : HTTP, processus externes, LLM, analyse de lockfiles |
| `agents` | `tools` et en dessous | nœuds : fonctions « état en entrée, mises à jour en sortie » |
| `orchestration` | `agents` et en dessous | graphe LangGraph (seul endroit qui importe `langgraph`) |
| `storage` | `schemas`, `runtime`, `config` | SQLAlchemy ; lecture par `queries`, écriture par `repositories` |
| `reporting` | `insights`, `storage`, `services`, `security` | modèle de rapport et rendu PDF |
| `worker` | `orchestration`, `storage`, `reporting`, `tools`, … | cycle de vie du processus, câblage de la `Toolbox` |
| `dashboard` | `insights`, `storage`, `worker.service` **seulement** | interface Streamlit |
| `cli` | comme `worker` | ligne de commande |

**Règles transverses appliquées par le test** : `subprocess` seulement dans `tools/runner.py` et `worker/service.py` ; `httpx`, `requests`, `urllib.request`, `socket` seulement dans `tools/http.py` ; `langgraph` seulement dans `orchestration/` ; `streamlit` et `plotly` seulement dans `dashboard/` ; `reportlab` dans `reporting/` ; `sqlalchemy` dans `storage/` ; les bibliothèques de LLM dans `tools/llm/` ; `pickle` et `marshal` interdits ; `eval`, `exec`, `os.system`, `os.popen`, `shell=True`, `unsafe_allow_html=True` interdits ; `extractall` seulement dans `security/archive.py` ; `Paragraph(` seulement dans `reporting/primitives.py` ; lecture de `os.environ` et `os.getenv` seulement dans `config.py` et `tools/runner.py` ; **tout nouveau paquet de premier niveau doit d'abord être déclaré dans le test**. Ces règles traduisent des critères d'acceptation des étapes 8 et 9 (aucun client LLM dans le dashboard, aucun `Paragraph` hors du constructeur sûr).

## 3. Arborescence complète

Légende : **[E]** existe et testé · **[7]**, **[8]**, **[9]** conçu à cette étape · **[10]** conçu ici · **[A]** à concevoir au moment de l'implémentation. Niveau : MVP, ADV (avancé).

```
C:\Users\REDIA\agentic-sbom\
├── pyproject.toml                          [E] à étendre par extras (§7)
├── README.md                               [10] MVP
├── FEATURES.md                             [E]
├── .env.example  .gitignore                [E]
├── scripts\                                [10] MVP   setup.ps1 run_tests.ps1 run_dashboard.ps1
│                                                      run_scan.ps1 make_fixtures.ps1
├── dashboard\app.py                        [8] MVP    lanceur de 3 lignes
├── docs\                                   voir §9
├── evaluation\                             [A] MVP    corpus, vérité terrain, exécuteur, métriques (étape 13)
├── src\agenticsbom\
│   ├── __init__.py                         [E]
│   ├── schemas.py                          [E]  contrats A1 à A5 (inchangé)
│   ├── config.py                           [10] MVP  Settings, SecretStr, chemins, limites
│   ├── cli.py                              [10] MVP  agenticsbom scan | serve | report
│   ├── runtime\
│   │   ├── contracts.py                    [7] MVP  RunConfig, RunStatus (+QUEUED, CANCELLED), NodeError,
│   │   │                                            TraceEvent, RepoInventory, SourceRawResult,
│   │   │                                            HumanDecision, ReviewItem
│   │   └── ports.py                        [10] MVP Protocols + Toolbox (§4)
│   ├── security\
│   │   ├── untrusted.py                    [10] MVP sanitize(), wrap_for_llm()
│   │   ├── secrets.py                      [10] MVP masquage pour journaux et exports
│   │   ├── paths.py                        [10] MVP chemins sous racines autorisées
│   │   ├── uploads.py                      [10] MVP liste blanche de fichiers, taille, contenu
│   │   └── archive.py                      [10] ADV  extraction sûre (zip-slip, bombe, liens)
│   ├── services\                           couche pure
│   │   ├── version_matcher.py              [E]
│   │   ├── report_validator.py             [E]  validateur A5 et gabarits (reste ici, voir §5)
│   │   ├── sbom_validator.py               [A] MVP
│   │   ├── vulnerability_verifier.py       [A] MVP  normalisation, dédoublonnage, provenance
│   │   ├── reachability_validator.py       [A] MVP  validation technique des symboles
│   │   ├── risk_engine.py                  [A] MVP  règles de priorité + descriptions françaises
│   │   └── remediation_validator.py        [A] MVP
│   ├── insights\                           pures, partagées dashboard et PDF
│   │   ├── severity.py kpi.py quickwins.py [8] MVP
│   │   ├── graph_layout.py                 [8] MVP  mise en page en couches (dashboard et PDF)
│   │   └── labels_en.py  labels_fr.py      [8][9] MVP
│   ├── tools\
│   │   ├── http.py                         [7] MVP  client unique : délais, retries, 429, taille max
│   │   ├── ratelimit.py  cache.py          [7] MVP  limiteur global par API, cache disque
│   │   ├── runner.py                       [10] MVP exécution d'outils externes (§6.4)
│   │   ├── osv.py nvd.py ghsa.py           [7] MVP  connecteurs indépendants
│   │   ├── grype.py syft.py                [7] MVP  scanners complémentaires
│   │   ├── epss.py kev.py                  [7] MVP  enrichissements
│   │   ├── lockfiles\                      [A] MVP  python (requirements, poetry, uv, pipfile) ; ADV npm
│   │   ├── python_imports.py               [A] MVP  analyse AST des imports
│   │   └── llm\                            [7] MVP  client, fournisseurs, cache, budget
│   ├── prompts\                            [E]  5 fichiers .md (package-data)
│   ├── agents\
│   │   └── a1_sbom.py … a5_reporting.py    [7] MVP  nœuds (état en entrée, mises à jour en sortie)
│   ├── orchestration\
│   │   ├── state.py routing.py graph.py    [7] MVP  routeurs purs séparés du graphe
│   │   ├── a3_subgraph.py limits.py        [7] MVP
│   │   └── serde.py                        [7] MVP  allow-list du sérialiseur, générée (§4)
│   ├── storage\
│   │   ├── db.py models.py                 [8] MVP  WAL, délai d'attente de verrou
│   │   ├── repositories.py                 [8] MVP  écriture (par le worker)
│   │   └── queries.py                      [8] MVP  lecture, renvoie des contrats
│   ├── worker\
│   │   ├── __main__.py                     [8] MVP  run | resume
│   │   ├── service.py                      [8] MVP  ScanService : start, status, resume
│   │   └── wiring.py                       [10] MVP construit la Toolbox réelle
│   ├── reporting\                          [9] voir l'étape 9 ; templates : voir §5
│   └── dashboard\                          [8] voir l'étape 8
└── tests\
    ├── helpers.py  test_*.py (4 fichiers)  [E]  216 tests, inchangés
    ├── architecture\test_import_rules.py   [E]  43 tests
    ├── security\ services\ tools\          [A]
    ├── agents\ orchestration\ storage\     [A]
    ├── insights\ dashboard\ reporting\     [A]
    ├── fixtures\                           [8] générateur de scans synthétiques
    └── integration\                        [A]  graphe complet avec outils et LLM factices
```

## 4. Contrats, ports et sérialiseur

| Module | Contenu | État |
|---|---|---|
| `schemas.py` | contrats A1 à A5 | [E], 216 tests |
| `runtime/contracts.py` | contrats d'exécution et de revue (liste de l'étape 7) | [7], à créer avec tests |
| `reporting/model.py` | `ReportModel` et blocs | [9], à créer avec tests |
| `config.py` | `Settings` | [10], à créer avec tests |
| `runtime/ports.py` | interfaces `SourceClient`, `EnrichmentClient`, `LlmClient`, `Exporter`, `ScanRepository`, `ToolRunner`, `Clock`, et la `Toolbox` qui les regroupe | [10], à créer |

**Pourquoi des ports** : `a5_export` doit produire un PDF, donc appeler `reporting`, mais la couche `agents` n'a pas le droit de l'importer. Le nœud appelle donc `toolbox.exporter.export(...)` (un port) ; `worker/wiring.py` branche l'implémentation réelle. Même principe pour la base (`ScanRepository`) et les connecteurs. En test, on branche des faux : c'est ce qui permet de tester tout le graphe sans réseau ni LLM. On limite le nombre de ports pour ne pas sur-construire.

**Sérialiseur LangGraph** : `orchestration/serde.py` génère l'allow-list à partir de **tous** les modules de contrats qui peuvent se trouver dans le State (`schemas`, `runtime.contracts`), pas d'une liste écrite à la main. Un test échoue si un modèle du State n'est pas dans la liste, et si un avertissement « unregistered type » apparaît (comportement vérifié à l'étape 7).

## 5. Modules partagés et conflits résolus entre les étapes 7, 8 et 9

| Conflit | Décision |
|---|---|
| `graph_model.py` conçu dans `dashboard/viewmodels` (étape 8), réutilisé par le PDF (étape 9) | **`insights/graph_layout.py`**, couche neutre |
| Sévérité, KPI, quick wins prévus sous `dashboard/viewmodels` | **`insights/`**, partagés |
| Libellés anglais (dashboard) et français (PDF) dans deux emplacements | **`insights/labels_en.py` et `labels_fr.py`**, avec **un seul** test de couverture des énumérations |
| `reporting/safe_text.py` (PDF) et besoin identique côté dashboard et prompts | Cœur dans **`security/untrusted.py`** (nettoyage, caractères de contrôle, U+202E, NUL, longueur) ; `reporting/safe_text.py` n'ajoute que le remplacement des glyphes absents de la police |
| `reporting/templates_fr.py` (étape 9) alors que `services/report_validator.py` contient déjà les gabarits, testés | **Les gabarits restent dans `services/`** (couche pure, utilisable par les agents et le PDF). `reporting/templates_fr.py` n'est pas créé : l'étape 9 est amendée sur ce point |
| `a5_export` dans le graphe (étape 7) mais `agents` n'a pas le droit d'importer `reporting` | Injection par le port `Exporter` (§4) |
| `worker` (étape 8) et `orchestration` (étape 7) : frontière floue | `orchestration` = le graphe ; `worker` = cycle de vie du processus, battement de cœur, reprise, câblage |
| Dashboard : `dashboard\` à la racine ou dans le paquet | Code dans `src/agenticsbom/dashboard/` ; `dashboard/app.py` est un lanceur |
| `schemas.py` importe `services.version_matcher` (import paresseux dans `RemediationItem`) | **Seule exception**, déclarée dans le test avec sa raison, et le test échoue si elle devient inutile. À supprimer le jour où cette cohérence passera dans `remediation_validator` |

## 6. Préoccupations transverses

### 6.1 Configuration et secrets (`config.py`)

- Un modèle `Settings` rempli **uniquement** depuis les variables d'environnement (préfixe `AGENTICSBOM_`, plus `NVD_API_KEY` et `LLM_API_KEY`). `.env` lu au démarrage par une fonction unique de `config.py` (bibliothèque `python-dotenv` ou lecture manuelle : décision à l'implémentation).
- Secrets typés **`SecretStr`** : le masquage dans `repr` doit être couvert par un test, pas supposé.
- Les clés n'entrent **jamais** dans le State, les événements, les journaux, les exports ni le dashboard (la page Settings montre « configuré / non configuré »). Seul `tools/llm` et le connecteur NVD les reçoivent, par injection.
- Les limites de débit et délais viennent de la configuration, jamais figées dans le code comme permanentes.

### 6.2 Journaux et trace d'audit

| | Journal (`logging`) | `TraceEvent` |
|---|---|---|
| Public | développeur | utilisateur, jury |
| Stockage | fichier JSON par scan sous `output\scans\<id>\logs` | table `events` |
| Contenu | diagnostics, exceptions nettoyées | « quel nœud, quel résultat, décidé par code ou LLM » |
| Corrélation | `scan_id` sur chaque ligne | `scan_id`, nœud, horodatage |

Un **filtre de masquage** (`security/secrets.py`) s'applique à tout journal : clés, en-têtes `Authorization`, valeurs `SecretStr`.

### 6.3 Fichiers importés et archives (`security/`)

- `paths.py` : normalisation, refus des chemins UNC et des noms réservés Windows (`CON`, `NUL`…), vérification d'appartenance aux `ALLOWED_SCAN_ROOTS` **après** résolution (liens symboliques et jonctions : comportement à tester sous Windows), longueur maximale.
- `uploads.py` : liste blanche de noms, taille bornée, contrôle de contenu (texte UTF-8, absence d'octets nuls, analyse TOML ou JSON selon le type), stockage sous un nom généré dans un répertoire temporaire.
- `archive.py` (avancé) : refus des chemins absolus, de `..`, des lettres de lecteur et des liens symboliques ; plafonds de nombre de fichiers, de taille décompressée, de ratio (bombe) et de profondeur ; archives imbriquées refusées ; extraction par copie de flux, **jamais** `extractall` (interdit ailleurs par le test).
- Corpus hostile de tests : zip-slip, bombe, lien symbolique, noms réservés, chemins trop longs.

### 6.4 Exécution isolée d'outils (`tools/runner.py`)

- Liste blanche d'exécutables (`syft`, `grype`, et `uv` seulement si la résolution contrôlée est activée) ; arguments en liste, **jamais** de shell ; arguments validés par expression régulière (nom de paquet, PURL, chemin) ; délai maximal ; taille de sortie bornée ; répertoire de travail temporaire ; **environnement épuré** (le processus fils ne reçoit pas les secrets) ; sortie traitée comme non fiable et validée par Pydantic.
- **Le code du projet analysé n'est jamais exécuté ni importé.** L'analyse est statique (AST).
- Limite honnête : sous Windows, il n'y a pas d'isolement réseau simple sans conteneur. La **résolution contrôlée de dépendances** (installer ou résoudre un projet sans verrou) reste donc **avancée** et exigera Docker ou WSL2. D'ici là, A1 lit des fichiers de verrouillage et des manifestes, sans rien installer.

> **Point découvert à cette étape (correction d'une consigne antérieure).** La correspondance nom de paquet / nom d'import a été prévue avec `importlib.metadata.packages_distributions()`. Cette fonction décrit **l'environnement Python où tourne AgenticSBOM**, pas celui du projet analysé. Pour un projet cible, il faut donc : (1) une table d'alias maintenue (`PyYAML`→`yaml`, `Pillow`→`PIL`, `scikit-learn`→`sklearn`, `beautifulsoup4`→`bs4`…) plus la normalisation du nom ; (2) si l'utilisateur fournit le dossier `site-packages` du projet, une lecture **sans exécution** des métadonnées (`top_level.txt`, `RECORD`) via `importlib.metadata.distributions(path=[...])` (non vérifié) ; (3) sinon `UNKNOWN`, jamais une supposition.

### 6.5 Données non fiables et injection de prompt

| Point d'entrée | Où il entre | Défense | Test |
|---|---|---|---|
| Textes d'avis (OSV, NVD, GHSA) | `tools/*` vers A2 et A3 | `sanitize`, encadrement `<untrusted_data>`, sortie Pydantic stricte, contrôles croisés | `tests/security`, `tests/agents` |
| README, commentaires, diff de correctif | A3 | idem ; la citation doit être textuelle et le symbole validé par le code | idem |
| Noms de fichiers et chemins | A1 | liste blanche de caractères, `security/paths.py` | `tests/security` |
| Noms, versions, métadonnées de paquets | A1 | motif PURL ; **jamais** passés à un shell | `tests/tools` |
| Notes de registres | A4 | encadrement ; l'agent ne choisit que parmi des options construites par le code | `tests/agents` |
| Réponses HTTP | `tools/http.py` | taille maximale, délais, pas de redirection hors hôte, JSON validé par Pydantic | `tests/tools` |
| Sortie du LLM | agents | schéma strict, contrôles croisés, commandes en liste blanche | `test_schemas.py` (existe) |
| Affichage dans le dashboard | `dashboard` | `st.text` et `st.code` seulement ; `unsafe_allow_html` interdit | `tests/architecture` + AppTest |
| Rendu PDF | `reporting` | `safe_text`, `primitives.py` seul constructeur de paragraphes | `tests/architecture` + `tests/reporting` |
| Archives téléversées | `security/archive.py` | voir §6.3 | `tests/security` |

### 6.6 Données d'exécution

`AGENTICSBOM_HOME` (par défaut `<dépôt>\output`) contient `scans\<scan_id>\` (SBOM, export JSON, PDF, journaux), `app.db`, `checkpoints.db`. Les caches (réponses HTTP et LLM) sont sous `AGENTICSBOM_CACHE_DIR` (par défaut `%LOCALAPPDATA%\agenticsbom\cache`). Tout est ignoré par Git. Politique de rétention : avancée.

> **Amendement du 2026-12-11.** La règle initiale « aucun chemin par défaut sur C: » venait du premier poste de travail, où le dépôt vivait sur `D:`. Le dépôt de référence est désormais `C:\Users\REDIA\agentic-sbom`. Les deux emplacements restent déplaçables sur n'importe quel disque par `AGENTICSBOM_HOME` et `AGENTICSBOM_CACHE_DIR`, sans toucher au code (implémenté et testé à la tâche E0-03).

## 7. Dépendances et extras (à ajouter au moment de chaque module, pas maintenant)

| Extra | Paquets | Version testée | Statut |
|---|---|---|---|
| (cœur) | `pydantic`, `packaging` | 2.14.4, 26.4 (vos tests) | en place |
| `tools` | `httpx` ; `python-dotenv` si retenu | non testées | à vérifier |
| `orchestration` | `langgraph`, `langgraph-checkpoint-sqlite` | 1.2.25, 3.1.3 (mon essai Linux) | à confirmer sous Windows |
| `storage` | `sqlalchemy` | non testée | à vérifier |
| `dashboard` | `streamlit`, `plotly` | 1.68.0, 7.2.0 (mon essai Linux) | à confirmer sous Windows |
| `report` | `reportlab` | 5.1.3 (mon essai Linux) | à confirmer sous Windows |
| `dev` | `pytest`, `pypdf` | 9.2.0 (vos tests), 7.3.1 (mon essai) | |
| SBOM CycloneDX | bibliothèque ou JSON écrit à la main | **non décidé, non testé** | à trancher à l'implémentation d'A1 |

Règle : chaque extra est ajouté le jour où son module arrive, avec la version **testée sous Windows**. Un point d'entrée `agenticsbom = "agenticsbom.cli:main"` ne sera déclaré qu'une fois `cli.py` écrit. Les marqueurs pytest `live` (réseau réel, ignoré par défaut) et `slow` seront enregistrés dans `pyproject.toml` à leur première utilisation.

## 8. Tests

Les 216 tests existants restent à leur place. Nouveaux sous-dossiers selon les modules ; **un test d'architecture est obligatoire dès maintenant** (43 tests déjà présents). Les connecteurs sont testés sur des **réponses HTTP enregistrées** ; les tests réseau réels portent le marqueur `live` et sont exclus par défaut. L'intégration teste le graphe complet avec outils et LLM factices.

## 9. Documentation et décisions (ADR)

`docs/` contient aujourd'hui `audit_v1_to_v2.md` et `step7` à `step10`. À créer : `architecture.md` (synthèse finale), `threat_model.md` (STRIDE simplifié, prévu au plan d'origine), `evaluation_protocol.md` (étape 13), `demo_script.md` (étape 14), `limitations.md`, et un dossier `adr/`.

| ADR | Décision | Origine | État |
|---|---|---|---|
| 001 | Contrats Pydantic comme source de vérité | consolidation | appliquée |
| 002 | LangGraph, un graphe unique pour tous les modes | étape 7 | proposée |
| 003 | SQLite via SQLAlchemy, mode WAL | étape 8 | proposée |
| 004 | Architecture hybride : code d'abord, LLM aux points de décision bornés | prompt initial | appliquée |
| 005 | Scan dans un sous-processus, pas dans Streamlit | étape 8 | proposée |
| 006 | Graphe interactif en Plotly | étape 8 | proposée |
| 007 | PDF avec ReportLab | étape 9 | proposée |
| 008 | Interface en anglais, rapport en français | étapes 8 et 9 | proposée |
| 009 | Aucun score de sécurité global | étape 8 | proposée |
| 010 | Retries réseau dans `tools/`, pas dans LangGraph | étape 7 | proposée |
| 011 | PURL comme identifiant stable des composants | consolidation | appliquée |
| 012 | Architecture en couches imposée par test | étape 10 | proposée |

## 10. MVP, avancé, expérimental

| MVP | Avancé | Expérimental |
|---|---|---|
| `config`, `security` (chemins, téléversements, texte non fiable, secrets) | `security/archive.py` | lecture de `site-packages` d'un projet tiers pour les noms d'import |
| `services` (cœur), `insights`, `tools` (http, osv, nvd, lockfiles Python, imports, llm) | npm, Docker, Tree-sitter | résolution contrôlée en conteneur |
| `agents`, `orchestration`, `storage`, `worker`, `cli` | rétention des données, annulation d'un scan | |
| `reporting` et `dashboard` selon les étapes 8 et 9 | | |
| Test d'architecture, scripts PowerShell, README | CI GitHub Actions, hook anti-secrets | |

## 11. Difficultés et risques de cette étape

- **Sur-ingénierie** : couches, ports et règles sont plus lourds qu'un script. Le risque est de passer plus de temps à structurer qu'à produire. Les ports sont limités à 7 et il n'y a aucun cadriciel d'injection.
- **Le test d'architecture ne voit que les imports écrits** : `importlib.import_module`, `__import__` et le code généré lui échappent. Ce n'est pas une garantie de sécurité complète.
- **Isolement sous Windows** : pas de réseau isolé sans conteneur ; la résolution de dépendances reste donc hors MVP.
- **Noms d'import** : voir l'encadré du §6.4, point qui modifie la conception d'A3.
- **Versions non testées** : `httpx`, `sqlalchemy`, `python-dotenv`, la bibliothèque CycloneDX.
- **Chemins Windows** : liens symboliques, jonctions, noms réservés, longueur maximale : comportement à tester sous Windows.
- **`SecretStr` et journaux** : le masquage n'est pas encore testé de bout en bout.
- **Exception `schemas` vers `services`** : dette technique connue et signalée.
- **Dérive entre documents** : sept documents de conception partagent des noms de modules ; cette étape les harmonise mais l'implémentation fera apparaître d'autres écarts.
- **Volume** : près de 50 modules restent à écrire, et rien n'est encore implémenté au-delà des contrats.

## 12. Critères d'acceptation de la structure

- S1. `tests/architecture` passe en continu, et chaque nouveau paquet est déclaré avant d'être créé.
- S2. Aucun module hors des portes désignées n'utilise réseau, processus, variables d'environnement, extraction d'archive ou construction de paragraphe PDF.
- S3. Le dashboard n'importe ni `tools`, ni `agents`, ni `orchestration`, ni LLM, et du `worker` seulement `service`.
- S4. Chaque paquet contient un `__init__.py` et chaque module de contrats est couvert par l'allow-list du sérialiseur (test dédié).
- S5. Le graphe complet s'exécute en test avec une `Toolbox` factice, sans réseau, sans LLM, sans clé.
- S6. Aucun secret dans un journal, un événement, un export ou le dashboard (corpus de test avec clés factices).
- S7. Les 216 tests existants continuent de passer à chaque ajout.
- S8. Le README permet d'installer et de lancer tests, scan et dashboard en suivant uniquement ses commandes PowerShell.

## 13. Décisions à valider

1. **Contrats d'exécution** dans un module séparé `runtime/contracts.py`, pour ne pas toucher à `schemas.py` (216 tests).
2. **Ports et `Toolbox`** pour brancher les implémentations réelles dans `worker`/`cli`.
3. **Gabarits du rapport conservés dans `services/`** (amendement de l'étape 9).
4. **Noyau de nettoyage du texte non fiable dans `security/untrusted.py`**, partagé par le PDF et le dashboard.
5. **Résolution contrôlée de dépendances hors MVP** (conteneur requis sous Windows).
6. **Correspondance nom de paquet / nom d'import** par table d'alias, puis lecture de métadonnées facultative, sinon `UNKNOWN`.

## 14. Statuts à ajouter à `FEATURES.md`

| Fonctionnalité | Statut | Preuve / limites |
|---|---|---|
| Test d'architecture des imports (couches, portes d'effets de bord, interdits) | TESTED après votre exécution de `pytest` | `tests/architecture/test_import_rules.py` ; lit les imports écrits, ne voit pas les imports dynamiques |
| Conception de l'arborescence (ce document) | NOT_SUPPORTED (non implémentée) | `docs/step10_project_structure.md` |
| `config`, `security`, `runtime`, `tools`, `agents`, `orchestration`, `storage`, `worker`, `cli`, `insights` | NOT_SUPPORTED | Non implémentés |
