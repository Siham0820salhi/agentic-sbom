# AgenticSBOM

**Plateforme multi-agents d'analyse de la chaîne d'approvisionnement logicielle.**
Projet de fin d'année, module IA agentique.

AgenticSBOM analyse un projet logiciel, construit son SBOM, identifie les vulnérabilités
de ses dépendances, étudie si le code vulnérable est réellement **atteignable**, propose
des corrections et produit un rapport vérifiable.

## Question de recherche

> *Does reachability analysis improve the prioritization of transitive dependency
> vulnerabilities compared with package-presence-based detection alone?*

Autrement dit : savoir qu'un paquet vulnérable est **présent** suffit-il, ou le fait de
démontrer qu'il est **utilisé** change-t-il la priorisation ? Les hypothèses sont à
mesurer expérimentalement ; elles ne sont pas démontrées à ce jour.

---

## Ce que le projet fait aujourd'hui

**Le pipeline fonctionne de bout en bout sur un vrai projet Python**, avec de vraies
données OSV, sans aucun appel à un modèle de langage :

```powershell
agenticsbom scan --path C:\chemin\vers\le\projet --allow-any-path
```

```
status            : COMPLETED_PARTIAL
components        : 6 (6 direct, 0 transitive)
alerts by presence: 77
after reachability: 10
reachability      : {'REACHABLE': 0, 'NOT_DEMONSTRATED': 67, 'UNKNOWN': 0, 'POTENTIALLY_USED': 10}
priority          : {'CRITICAL': 1, 'HIGH': 3, 'MEDIUM': 1, 'LOW': 45, 'UNKNOWN': 27}
```

Les cinq agents sont orchestrés par un graphe LangGraph : A1 lit les dépendances et
construit le SBOM, A2 interroge OSV et vérifie les versions avec PEP 440, A3 analyse les
imports du code par AST, A4 construit les options de correction et applique les règles de
priorité, A5 produit les faits et l'export JSON.

### Résultat de l'évaluation

Sur un corpus de **4 projets et 609 avis réels**, **609 alertes par présence de paquet**
deviennent **123 alertes à examiner** une fois l'atteignabilité prise en compte, soit
**80 % de dépriorisation**. Le projet témoin, dont l'unique dépendance est utilisée,
donne **0 %** : la méthode ne réduit pas aveuglément.

| Projet | Composants | A : par présence | B : à examiner | Réduction |
|---|---|---|---|---|
| bigapp | 20 | 352 | 87 | 75 % |
| dataproc | 5 | 176 | 22 | 88 % |
| webapp | 6 | 77 | 10 | 87 % |
| cleanproj (témoin) | 1 | 4 | 4 | **0 %** |

Tableaux complets : [`evaluation/results/RESULTS.md`](evaluation/results/RESULTS.md).
Reproduire : `python evaluation/run_evaluation.py`.

**Déprioriser n'est pas écarter.** Une alerte `NOT_DEMONSTRATED` reste dans le rapport ;
elle est classée plus bas parce qu'aucun chemin d'usage n'a été démontré dans le périmètre
examiné. Les `UNKNOWN` comptent toujours du côté du travail à faire.

### Ce qui n'existe pas

| Fait et testé | Non implémenté |
|---|---|
| Contrats Pydantic des 5 agents, graphe LangGraph, ports et `Toolbox` | Agents pilotés par un modèle de langage ; affinage itératif de l'atteignabilité |
| Sources **OSV**, **NVD** et **Grype**, score CVSS v3.x, PEP 440 | GHSA, EPSS, KEV, CVSS 4.0 |
| Atteignabilité au **niveau paquet**, sur un vrai **graphe transitif** | Niveau fonction : `REACHABLE` n'est jamais produit |
| **Syft** en second avis d'inventaire, **Grype** en référence externe (`--syft`, `--grype`) | Vérité terrain indépendante : Grype n'en est pas une |
| Mode déterministe complet | Appels LLM (les 5 prompts existent, aucun n'est exécuté) |
| Export **SBOM CycloneDX 1.5** avec graphe et états VEX, **validé contre le schéma officiel** | npm, Debian, Docker |
| Source **NVD** (option `--nvd`) : CVSS du NIST et correspondances CPE | GHSA, EPSS, KEV |
| **Rapports HTML et PDF** générés à chaque scan, **tableau de bord** 7 pages en thème sombre, scan lançable depuis l'interface | Stockage SQLite, file d'attente de scans, worker permanent |
| Portes de sécurité, configuration, masquage des secrets | Vérité terrain indépendante (donc ni précision ni rappel) |

Toutes les limites sont écrites dans [`docs/limitations.md`](docs/limitations.md), et
l'état exact de chaque fonctionnalité avec sa preuve dans [`FEATURES.md`](FEATURES.md).

Suite de tests actuelle : **1384 tests** (1380 réussis, 1 ignoré avec son motif, 3 marqués `live` et exclus par défaut).

### Pour la démonstration

**[`INSTALL.md`](INSTALL.md)** installe le projet sur une machine neuve (Git, Python,
clone, tests, scan, dashboard, rapports), commande par commande.

**[`DEMO.md`](DEMO.md)** donne toutes les commandes dans l'ordre, avec ce que chacune
fait, ce que vous devez voir, un mode hors ligne de secours et les questions probables
du jury avec leur réponse.

```powershell
.\scripts\run_scan.ps1 -Path .\evaluation\corpus\webapp -ScanId demo  # analyse réelle
start .\output\scans\demo\rapport.pdf                                 # rapport généré
.\scripts\run_dashboard.ps1                                           # tableau de bord
start .\RAPPORT.docx                                                  # rapport de projet
```

---

## Installation

Prérequis : **Windows**, **PowerShell**, **Python 3.11**.

Si Python 3.11 n'est pas installé :

```powershell
winget install --id Python.Python.3.11 -e
```

Fermez puis rouvrez PowerShell, placez-vous dans le dépôt et lancez :

```powershell
.\scripts\setup.ps1
```

Le script crée `.venv`, installe le projet en mode éditable, copie `.env.example` vers
`.env` et exécute la suite de tests. Il est idempotent : le relancer ne casse rien.

<details>
<summary>Faire la même chose à la main</summary>

```powershell
py -3.11 -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest -q
```
</details>

Si PowerShell refuse d'exécuter les scripts, autorisez-les **pour la fenêtre
courante seulement** :

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

### Reproductibilité vérifiée

À partir d'un clone neuf et de ces seules commandes, les versions obtenues sont
identiques à celles de la validation de référence : Python 3.11.9, pydantic 2.14.4,
packaging 26.4, pytest 9.2.0.

---

## Lancer les tests

```powershell
.\scripts\run_tests.ps1                     # toute la suite
.\scripts\run_tests.ps1 tests\security      # un dossier
.\scripts\run_tests.ps1 -Detailed           # test par test
.\scripts\run_tests.ps1 -Live               # inclut les tests qui appellent le réseau
```

Les tests marqués `live` touchent un service réel ; ils sont **exclus par défaut**.

---

## Utiliser le scanner

```powershell
# analyser un projet (chemin libre, usage local)
agenticsbom scan --path C:\projects\mon-projet --allow-any-path

# ou en restreignant aux racines autorisees
$env:AGENTICSBOM_ALLOWED_SCAN_ROOTS = "C:\projects"
agenticsbom scan --path C:\projects\mon-projet

# relancer l'evaluation sur le corpus
python evaluation/run_evaluation.py
```

Le resultat JSON contient le SBOM, les vulnerabilites, les findings d'atteignabilite, le
plan de remediation et les metriques de comparaison. Chaque analyse ecrit quatre
fichiers dans `output\scans\<scan-id>\` : les donnees completes (`scan.json`), le
SBOM CycloneDX (`sbom.cdx.json`), le rapport a l'ecran (`rapport.html`) et le rapport a
transmettre (`rapport.pdf`).

```powershell
# regenerer les rapports d'une analyse deja faite, sans la rejouer
agenticsbom report --scan-json .\output\scans\demo\scan.json
```

---

## Configuration

Tout passe par des variables d'environnement, lues une seule fois par `config.py`, qui
est le seul fichier du projet autorisé à les lire (règle vérifiée par un test).
`.env.example` documente les 13 variables, toutes facultatives.

```powershell
AGENTICSBOM_ALLOWED_SCAN_ROOTS = "C:\projects"   # dossiers analysables (vide = aucun)
AGENTICSBOM_HOME               = "<dépôt>\output"              # résultats
AGENTICSBOM_CACHE_DIR          = "%LOCALAPPDATA%\agenticsbom\cache"
LLM_MODE                       = "off"           # off | cloud | local
```

**Aucune clé d'API n'est nécessaire.** Le mode déterministe (`LLM_MODE=off`) est le mode
normal : tout le pipeline doit fonctionner sans appel payant. Les clés éventuelles sont
stockées en `SecretStr` et masquées dans les journaux, les traces et les exports.

---

## Principes du projet

1. **Code d'abord, LLM aux points de décision bornés.** Le code collecte, valide,
   compare les versions, calcule les scores, décide des statuts. Le LLM arbitre entre
   des options construites par le code, propose des symboles candidats à vérifier et
   rédige du texte. Il ne produit jamais un chiffre ni un statut.
2. **Honnêteté épistémique.** L'absence de preuve n'est pas une preuve d'absence.
   `NOT_DEMONSTRATED` ne signifie pas « sûr » ; le statut `NOT_AFFECTED` n'existe pas
   dans les contrats. Le nombre de bases ayant retourné une vulnérabilité n'est pas un
   nombre de confirmations indépendantes.
3. **Tout ce qui vient de l'extérieur est hostile.** Avis, README, diffs, noms de
   fichiers et chemins passent par `security/` avant d'atteindre un LLM, un PDF ou
   l'interface.
4. **Rien n'est exécuté chez l'utilisateur.** Le code du projet analysé n'est jamais
   lancé ni importé : l'analyse est statique. Les commandes de correction sont
   proposées, jamais exécutées.
5. **Pas de fausse progression.** Une fonctionnalité n'est `TESTED` que si un test du
   dépôt le prouve.

---

## Architecture

Les couches sont imposées par un test (`tests/architecture/test_import_rules.py`) qui
lit les imports du code source : un module qui enfreint une règle fait échouer la suite.

| Couche | Peut importer | Rôle |
|---|---|---|
| `schemas` | rien | contrats métier des agents A1 à A5 |
| `runtime` | `schemas` | contrats d'exécution et ports (interfaces) |
| `config` | rien | réglages et secrets, **seule porte vers l'environnement** |
| `security` | `config` | texte non fiable, secrets, chemins, fichiers reçus |
| `services` | `schemas`, `runtime`, `security` | logique déterministe pure |
| `insights` | `schemas`, `runtime` | KPI, sévérité, libellés, mise en page du graphe |
| `tools` | couches basses | adaptateurs : HTTP, outils externes, LLM |
| `agents` | `tools` et en dessous | les nœuds du graphe |
| `orchestration` | `agents` et en dessous | le graphe LangGraph |
| `storage` | `schemas`, `runtime`, `config` | SQLite via SQLAlchemy |
| `reporting` | `insights`, `storage`, `services`, `security` | rapport PDF |
| `worker`, `cli` | tout le reste | câblage et cycle de vie |
| `dashboard` | `insights`, `storage`, `worker.service` | interface Streamlit |

Une **porte unique par effet de bord** : le réseau dans `tools/http.py`, les processus
externes dans `tools/runner.py`, l'environnement dans `config.py`, l'extraction
d'archives dans `security/archive.py`. Ce sont des règles testées, pas des conventions.

Les nœuds reçoivent leurs outils dans une `Toolbox` injectée : en test on y branche des
faux, ce qui permettra d'exécuter le graphe entier sans réseau, sans LLM et sans clé.

---

## Documentation

| Fichier | Contenu |
|---|---|
| [FEATURES.md](FEATURES.md) | état et maturité de chaque fonctionnalité, avec preuves |
| [docs/step7_langgraph_workflow.md](docs/step7_langgraph_workflow.md) | conception du graphe, nœuds, routeurs, reprise |
| [docs/step8_dashboard_design.md](docs/step8_dashboard_design.md) | conception du dashboard, vocabulaire d'affichage, KPI |
| [docs/step9_pdf_report_design.md](docs/step9_pdf_report_design.md) | conception du rapport PDF, 14 sections |
| [docs/step10_project_structure.md](docs/step10_project_structure.md) | arborescence, couches, ADR 001 à 012 |
| [docs/step11_backlog.md](docs/step11_backlog.md) | les 100 tâches, dépendances, priorités |
| [docs/audit_v1_to_v2.md](docs/audit_v1_to_v2.md) | ce que la consolidation des contrats a corrigé |
| [docs/guide_technique.md](docs/guide_technique.md) | **comprendre le code fichier par fichier** : rôle, règles encodées, où modifier quoi |
| [docs/architecture.md](docs/architecture.md) | synthèse de l'architecture réellement implémentée, ADR |
| [docs/threat_model.md](docs/threat_model.md) | modèle de menace STRIDE, menaces acceptées |
| [docs/prompt_maitre.md](docs/prompt_maitre.md) | contexte complet du projet, pour reprendre le travail |

Restent à écrire : `architecture.md`, `threat_model.md`, `limitations.md` et le dossier
`adr/` (tâches E12-02 et E12-03).

---

## Limites connues

- Comparaison de versions : **PyPI uniquement** (PEP 440). npm, Debian et les plages
  SemVer ou Git renvoient `UNDETERMINED`, jamais une supposition.
- Analyse d'atteignabilité : **statique**. Les appels dynamiques et la réflexion lui
  échappent. Beaucoup de résultats seront `UNKNOWN` au niveau fonction.
- Les défenses contre l'injection de prompt sont vérifiées **au niveau des contrats** ;
  leur résistance sémantique face à un vrai modèle n'est pas mesurée.
- Protection des chemins validée sur **jonction** Windows ; le cas du lien symbolique
  n'a pas pu être testé faute de droits.
- Les archives ZIP ne sont pas acceptées : leurs défenses sont prévues en E0-07.

---

## Contexte

Projet académique. Les résultats expérimentaux ne sont pas encore produits : aucune
conclusion sur la question de recherche ne doit être tirée de ce dépôt en l'état.
