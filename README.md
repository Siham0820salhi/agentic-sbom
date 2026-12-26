# AgenticSBOM

**Plateforme multi-agents d'analyse de la chaîne d'approvisionnement logicielle.**

Projet académique de fin d'année consacré à l'IA agentique et à la sécurité de la chaîne d'approvisionnement logicielle.

AgenticSBOM analyse les dépendances d'un projet Python afin de construire un inventaire logiciel (SBOM), d'identifier les vulnérabilités connues, d'examiner les indices d'utilisation des dépendances dans le code et de proposer des pistes de remédiation.

Le projet utilise un pipeline composé de cinq agents orchestrés avec **LangGraph**. Son fonctionnement normal est déterministe et ne nécessite aucun appel à un modèle de langage.

## Objectif du projet

La question de recherche étudiée est :

> *Does reachability analysis improve the prioritization of transitive dependency vulnerabilities compared with package-presence-based detection alone?*

L'objectif est d'étudier si l'analyse des indices d'utilisation des dépendances peut améliorer la priorisation des vulnérabilités par rapport à une détection fondée uniquement sur la présence des paquets.

Cette question constitue un objectif expérimental. Aucune conclusion générale n'est affirmée ici.

## Fonctionnalités implémentées

| Composant | Fonction |
|---|---|
| **A1 – Inventaire** | Analyse les fichiers de dépendances et construit le SBOM. |
| **A2 – Vulnérabilités** | Interroge OSV et peut utiliser NVD comme source complémentaire. |
| **A3 – Atteignabilité** | Analyse statiquement les indices d'utilisation des dépendances au niveau paquet. |
| **A4 – Remédiation** | Propose des options de correction et leur priorisation. |
| **A5 – Rapport** | Prépare les informations de l'analyse et les exports. |

Les agents sont orchestrés dans un graphe LangGraph et partagent un état d'analyse structuré.

### Analyse des dépendances

- Prise en charge des fichiers de dépendances Python implémentés dans le projet.
- Analyse statique des imports Python à l'aide de l'AST, sans exécuter le code du projet analysé.
- Gestion des résolutions de dépendances, notamment les variantes conditionnelles de `uv.lock`.
- Deux modes de résolution : `selected` et `all_variants`.
- Génération d'un SBOM au format CycloneDX 1.5.

### Détection des vulnérabilités

- OSV comme source principale de vulnérabilités.
- NVD comme source complémentaire optionnelle.
- Vérification des versions avec les règles PEP 440 pour les paquets Python.
- Grype peut être lancé pour comparer les résultats avec un outil externe.

### Analyse de l'utilisation des dépendances

L'analyse est statique et porte sur les indices d'utilisation des paquets.

Les résultats peuvent notamment prendre les statuts suivants :

- `POTENTIALLY_USED` : des indices d'utilisation ont été identifiés.
- `NOT_DEMONSTRATED` : aucune utilisation n'a été démontrée dans le périmètre examiné.
- `UNKNOWN` : les informations disponibles ne permettent pas de conclure.

**Limite importante :** l'analyse ne démontre pas l'atteignabilité au niveau fonction. Le statut `REACHABLE` n'est pas actuellement produit. `NOT_DEMONSTRATED` ne signifie pas qu'un paquet est sûr ou qu'une vulnérabilité est inexploitable.

### Remédiation et rapports

- Proposition de corrections, sans modification automatique du projet analysé.
- Production des données d'analyse dans `scan.json`.
- Export SBOM CycloneDX lorsque disponible.
- Génération de rapports HTML et PDF.
- Possibilité de régénérer les rapports à partir d'un fichier `scan.json` existant.

## Ce qui n'est pas implémenté

Les éléments suivants ne doivent pas être considérés comme des fonctionnalités disponibles :

- Agents autonomes pilotés par un LLM.
- Analyse d'atteignabilité au niveau fonction démontrant un statut `REACHABLE`.
- Exécution automatique des commandes de correction.
- Support général des écosystèmes npm, Debian et Docker.
- Intégration complète de GHSA, EPSS et KEV.
- Analyse dynamique du comportement du projet.
- Démonstration expérimentale indépendante de la précision et du rappel de la détection.

Les cinq fichiers de prompts présents dans le projet ne signifient pas que les agents effectuent actuellement des appels à un modèle de langage.

Pour connaître les limites détaillées et l'état des fonctionnalités, consulter [FEATURES.md](FEATURES.md) et [docs/limitations.md](docs/limitations.md).

## Installation

**Prérequis :**
- Windows
- PowerShell
- Python 3.11

Depuis le dépôt du projet :

```powershell
.\scripts\setup.ps1
```

Ce script automatise la préparation de l'environnement de développement.

Pour effectuer l'installation manuellement :

```powershell
py -3.11 -m venv .venv

Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

.\.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip

pip install -e ".[dev]"
```

Le fichier `.env.example` présente les variables de configuration disponibles. Il peut être copié vers `.env` pour personnaliser l'environnement local.

## Exécuter les tests

```powershell
# Suite complète
.\scripts\run_tests.ps1

# Tests d'un dossier ou d'un fichier
.\scripts\run_tests.ps1 tests\security

# Affichage détaillé
.\scripts\run_tests.ps1 -Detailed

# Inclure les tests marqués live
.\scripts\run_tests.ps1 -Live
```

Les tests `live` peuvent nécessiter un accès réseau. Ils sont exclus de l'exécution standard.

## Utiliser le scanner

Exemple d'analyse d'un projet :

```powershell
agenticsbom scan --path "C:\projects\mon-projet" --allow-any-path
```

Pour limiter l'analyse à des racines autorisées :

```powershell
$env:AGENTICSBOM_ALLOWED_SCAN_ROOTS = "C:\projects"

agenticsbom scan --path "C:\projects\mon-projet"
```

Quelques options disponibles :

```powershell
agenticsbom scan --help
```

- `--python-version` : précise la version de Python ciblée.
- `--resolution-mode` : sélectionne `selected` ou `all_variants`.
- `--nvd` : active la source NVD.
- `--grype` : active la comparaison avec Grype.
- `--syft` : active l'inventaire complémentaire avec Syft.

Le mode `all_variants` ne doit pas être combiné avec `--python-version`.

### Régénérer les rapports

À partir d'une analyse déjà effectuée :

```powershell
agenticsbom report --scan-json ".\output\scans\demo\scan.json"
```

Cette commande régénère les rapports à partir des données existantes. Elle ne relance pas l'analyse des dépendances.

## Principes de conception

1. **Analyse statique :** le code du projet analysé n'est pas exécuté ni importé par le scanner.
2. **Fonctionnement déterministe :** le pipeline standard fonctionne sans modèle de langage ni clé d'API.
3. **Prudence dans l'interprétation :** l'absence d'indice d'utilisation ne prouve pas l'absence de risque.
4. **Remédiation contrôlée :** les corrections sont proposées, mais jamais exécutées automatiquement.
5. **Traçabilité :** les résultats et les limites de l'analyse doivent rester consultables.

## Documentation

| Document | Description |
|---|---|
| [INSTALL.md](INSTALL.md) | Installation et configuration du projet. |
| [FEATURES.md](FEATURES.md) | État et maturité des fonctionnalités. |
| [PIPELINE.md](PIPELINE.md) | Fonctionnement du pipeline et rôle des cinq agents. |
| [AUDIT.md](AUDIT.md) | Informations relatives à l'audit du projet. |
| [docs/architecture.md](docs/architecture.md) | Architecture du système. |
| [docs/limitations.md](docs/limitations.md) | Limites connues et périmètre fonctionnel. |
| [docs/threat_model.md](docs/threat_model.md) | Modèle de menace. |
| [docs/step7_langgraph_workflow.md](docs/step7_langgraph_workflow.md) | Workflow LangGraph. |
| [docs/step8_dashboard_design.md](docs/step8_dashboard_design.md) | Conception du tableau de bord. |
| [docs/step9_pdf_report_design.md](docs/step9_pdf_report_design.md) | Conception du rapport PDF. |
| [docs/step10_project_structure.md](docs/step10_project_structure.md) | Structure du projet. |
| [docs/step11_backlog.md](docs/step11_backlog.md) | Backlog du projet. |

## Évaluation

Le projet contient un corpus d'évaluation dans `evaluation/corpus` et des scripts associés.

Pour lancer l'évaluation :

```powershell
python evaluation/run_evaluation.py
```

Les résultats doivent être interprétés à partir des données effectivement produites par cette exécution et des fichiers de résultats correspondants. Aucun pourcentage de réduction ni aucune conclusion expérimentale générale ne sont revendiqués dans ce README.

---

**AgenticSBOM — analyser les dépendances, identifier les vulnérabilités et mieux comprendre les indices d'utilisation.**