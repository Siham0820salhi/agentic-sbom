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

## État du projet

Ce dépôt est un projet en cours de construction. L'état exact de chaque fonctionnalité
est tenu à jour dans **[FEATURES.md](FEATURES.md)**, avec sa preuve et ses limites.

| Ce qui existe et est testé | Ce qui n'existe pas encore |
|---|---|
| Les contrats Pydantic des 5 agents (`schemas.py`) | Les 5 agents eux-mêmes (le graphe tourne, mais avec des nœuds factices) |
| Les contrats d'exécution et les 7 ports (`runtime/`) | Les connecteurs OSV, NVD, GHSA, EPSS, KEV |
| La configuration et les secrets (`config.py`) | Le stockage, le worker, la ligne de commande |
| Les portes de sécurité (`security/`) | Le dashboard Streamlit et le rapport PDF |
| La comparaison de versions PEP 440 et les plages OSV | L'évaluation expérimentale |
| Le graphe LangGraph, exécutable **avec des nœuds factices** | — |
| Le test d'architecture des couches | — |

**Aucun scan n'est possible aujourd'hui.** `scripts\run_scan.ps1` et
`scripts\run_dashboard.ps1` existent, le disent clairement et indiquent les tâches
manquantes. Le plan de travail complet est dans
**[docs/step11_backlog.md](docs/step11_backlog.md)** : 100 tâches, dont 10 terminées.

Suite de tests actuelle : **846 tests** (845 réussis, 1 ignoré avec son motif).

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
