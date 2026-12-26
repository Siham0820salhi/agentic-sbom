# Installation et démarrage — AgenticSBOM

Ce document explique comment installer AgenticSBOM sous Windows, configurer l'environnement, lancer les tests et effectuer une première analyse.

## 1. Prérequis

Environnement de référence :

- Windows 10 ou 11.
- Python 3.11.
- PowerShell.
- Git.
- Connexion Internet pour les analyses utilisant les sources de vulnérabilités en ligne.

Outils complémentaires facultatifs :

- **Syft** : inventaire logiciel complémentaire.
- **Grype** : analyse des vulnérabilités à partir du SBOM CycloneDX généré par AgenticSBOM.

Syft et Grype ne sont pas nécessaires pour installer ou utiliser les fonctionnalités principales du projet.

## 2. Récupérer le projet

Si le dépôt n'est pas encore présent sur la machine :

```powershell
git clone https://github.com/Siham0820salhi/agentic-sbom.git
cd agentic-sbom
```

Si le dépôt existe déjà :

```powershell
cd D:\AgenticSBOM
git pull --ff-only origin main
```

## 3. Installation automatique

Le projet fournit un script d'installation pour Windows :

```powershell
.\scripts\setup.ps1
```

Ce script :

1. Vérifie la disponibilité de Python 3.11.
2. Crée l'environnement virtuel `.venv` s'il n'existe pas.
3. Installe le projet et ses dépendances de développement avec `pip install -e ".[dev]"`.
4. Crée `.env` à partir de `.env.example` si le fichier n'existe pas.
5. Exécute la suite de tests avec `pytest -q`.

Si Python 3.11 n'est pas installé, le script indique la commande suivante :

```powershell
winget install --id Python.Python.3.11 -e
```

Après installation de Python, rouvrez PowerShell et relancez le script.

## 4. Installation manuelle

Si nécessaire, l'installation peut également être réalisée étape par étape.

### 4.1. Vérifier Python

```powershell
py -3.11 -V
```

### 4.2. Créer l'environnement virtuel

```powershell
py -3.11 -m venv .venv
```

### 4.3. Activer l'environnement

```powershell
.\.venv\Scripts\Activate.ps1
```

Si PowerShell bloque l'activation des scripts, vous pouvez utiliser directement l'interpréteur de l'environnement virtuel :

```powershell
.\.venv\Scripts\python.exe --version
```

### 4.4. Installer le projet

```powershell
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

### 4.5. Vérifier l'installation

```powershell
python -m pytest -q
```

## 5. Configuration de l'environnement

Le fichier `.env.example` contient les variables de configuration disponibles.

Si `.env` n'a pas été créé automatiquement :

```powershell
Copy-Item .env.example .env
```

Le fichier `.env` est local et ne doit jamais être ajouté au dépôt Git.

### 5.1. Mode déterministe

Le projet peut fonctionner sans clé API LLM et sans appel payant.

La configuration par défaut est :

```dotenv
LLM_MODE=off
LLM_PROVIDER=
LLM_MODEL=
LLM_API_KEY=
```

Le mode `off` utilise les mécanismes déterministes et les modèles de génération intégrés au projet.

### 5.2. Autoriser les répertoires à analyser

Par défaut, aucune racine de scan n'est autorisée.

Il faut donc renseigner `AGENTICSBOM_ALLOWED_SCAN_ROOTS` dans `.env`.

Exemple :

```dotenv
AGENTICSBOM_ALLOWED_SCAN_ROOTS=D:\AgenticSBOM\evaluation\corpus
```

Pour autoriser plusieurs répertoires sous Windows, les séparer avec un point-virgule :

```dotenv
AGENTICSBOM_ALLOWED_SCAN_ROOTS=D:\AgenticSBOM\evaluation\corpus;D:\MesProjets
```

Seuls les répertoires autorisés peuvent être analysés avec le contrôle normal des chemins.

L'option `--allow-any-path` permet de contourner cette restriction pour une exécution explicite. Elle doit être utilisée avec précaution.

### 5.3. Sources de vulnérabilités

La clé NVD est facultative :

```dotenv
NVD_API_KEY=
```

Sans clé, les requêtes NVD sont soumises à une limite de débit plus faible.

Les autres paramètres réseau disposent de valeurs par défaut dans `.env.example`.

### 5.4. Mode hors ligne

Pour empêcher les appels réseau des clients HTTP du projet :

```dotenv
AGENTICSBOM_OFFLINE=true
```

Pour réactiver les appels réseau :

```dotenv
AGENTICSBOM_OFFLINE=false
```

Le mode hors ligne ne remplace pas les données de vulnérabilités : il empêche leur récupération sur les services distants.

### 5.5. Répertoire des résultats

Par défaut, les résultats sont enregistrés dans le répertoire `output` du dépôt.

La variable suivante permet de modifier leur emplacement :

```dotenv
AGENTICSBOM_HOME=
```

Le cache HTTP et LLM utilise par défaut le répertoire local de l'utilisateur.

## 6. Exécuter les tests

Le script fourni permet d'exécuter les tests :

```powershell
.\scripts\run_tests.ps1
```

Pour afficher le détail de chaque test :

```powershell
.\scripts\run_tests.ps1 -Detailed
```

Pour inclure les tests marqués `live` :

```powershell
.\scripts\run_tests.ps1 -Live
```

Pour lancer les tests d'un dossier ou d'un fichier :

```powershell
.\scripts\run_tests.ps1 tests\security
```

Par défaut, les tests qui nécessitent un véritable service réseau sont exclus.

Il est également possible d'utiliser directement pytest :

```powershell
python -m pytest -q
```

## 7. Lancer une analyse

La commande principale est :

```powershell
agenticsbom scan --path <chemin-du-projet>
```

Exemple avec le corpus de validation :

```powershell
agenticsbom scan --path .\evaluation\corpus\cleanproj --scan-id cleanproj-demo
```

Le répertoire contenant le projet analysé doit être autorisé dans `AGENTICSBOM_ALLOWED_SCAN_ROOTS`.

### 7.1. Options disponibles

Consulter l'aide complète :

```powershell
agenticsbom scan --help
```

Principales options :

| Option | Description |
|---|---|
| `--path` | Répertoire du projet à analyser. |
| `--output` | Chemin personnalisé du résultat JSON. |
| `--scan-id` | Identifiant de l'analyse. |
| `--python-version` | Version Python cible pour la résolution des dépendances. |
| `--resolution-mode` | Mode de résolution : `selected` ou `all_variants`. |
| `--nvd` | Active la source NVD. |
| `--nvd-max` | Nombre maximal de requêtes NVD, par défaut 10. |
| `--syft` | Active l'inventaire complémentaire Syft. |
| `--grype` | Active l'analyse Grype du SBOM généré. |
| `--allow-any-path` | Autorise explicitement un chemin en dehors des racines configurées. |

Le mode de résolution par défaut est `selected`.

Le mode `all_variants` permet de conserver les différentes résolutions conditionnelles présentes dans un fichier `uv.lock`. Il ne doit pas être combiné avec `--python-version`.

### 7.2. Exemple avec Syft et Grype

Si les deux outils sont installés et disponibles dans le `PATH` :

```powershell
agenticsbom scan --path .\evaluation\corpus\cleanproj --scan-id cleanproj-tools --syft --grype
```

Syft apporte un inventaire complémentaire. Il ne remplace pas le SBOM généré par AgenticSBOM.

Grype analyse le SBOM CycloneDX produit par le projet. Ses résultats sont complémentaires aux sources de vulnérabilités utilisées par AgenticSBOM.

## 8. Fichiers générés

Par défaut, les résultats d'une analyse sont placés dans :

```text
output/
└── scans/
    └── <scan_id>/
        ├── scan.json
        ├── sbom.cdx.json
        ├── rapport.html
        ├── rapport.pdf
        └── grype-results.json
```

La présence de certains fichiers dépend de l'exécution :

- `scan.json` : rapport principal de l'analyse.
- `sbom.cdx.json` : SBOM CycloneDX lorsqu'un document SBOM est produit.
- `rapport.html` : rapport HTML.
- `rapport.pdf` : rapport PDF.
- `grype-results.json` : résultats détaillés Grype lorsque l'outil a été interrogé et disponible.

Le répertoire `output/` contient des données générées localement et n'est pas destiné à être versionné dans Git.

## 9. Régénérer les rapports

Il est possible de régénérer les rapports HTML et PDF à partir d'un `scan.json` existant, sans relancer l'analyse.

Commande :

```powershell
agenticsbom report --scan-json <chemin-vers-scan.json>
```

Exemple :

```powershell
agenticsbom report --scan-json .\output\scans\cleanproj-demo\scan.json
```

Cette commande :

- relit le rapport JSON existant ;
- récupère les résultats Grype détaillés s'ils sont présents ;
- génère à nouveau `rapport.html` et `rapport.pdf` ;
- ne relance pas les analyses de vulnérabilités ;
- ne régénère pas le SBOM.

Le résultat reste donc basé sur les données du scan initial.

## 10. Vérifications après installation

Pour vérifier l'environnement :

```powershell
python --version
python -m pip show agenticsbom
```

Pour vérifier la commande CLI :

```powershell
agenticsbom scan --help
agenticsbom report --help
```

Pour vérifier les tests :

```powershell
.\scripts\run_tests.ps1
```

Pour vérifier les outils complémentaires :

```powershell
syft version
grype version
```

Ces deux dernières commandes sont facultatives si les outils ne sont pas installés.

## 11. Dépannage

### Python 3.11 introuvable

Vérifier :

```powershell
py -3.11 -V
```

Si Python n'est pas disponible, l'installer puis rouvrir PowerShell.

### Environnement virtuel absent

Relancer :

```powershell
.\scripts\setup.ps1
```

### Projet non reconnu par la CLI

Vérifier que l'environnement virtuel est activé et que le projet est installé :

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

### Chemin de scan refusé

Vérifier la valeur de `AGENTICSBOM_ALLOWED_SCAN_ROOTS` dans `.env`.

Le répertoire du projet à analyser doit se trouver dans une racine autorisée.

### Syft ou Grype indisponible

Vérifier que l'exécutable est installé et accessible depuis le `PATH` :

```powershell
syft version
grype version
```

Ces outils sont facultatifs pour les analyses principales.

### Rapports non générés

Vérifier que le chemin fourni à `--scan-json` correspond à un fichier existant :

```powershell
Test-Path .\output\scans\<scan_id>\scan.json
```

Puis relancer la génération :

```powershell
agenticsbom report --scan-json .\output\scans\<scan_id>\scan.json
```

---

## 12. Sécurité et bonnes pratiques

- Ne jamais versionner `.env` ni les clés API.
- Ne pas analyser un répertoire sans autorisation.
- Ne pas considérer les résultats `NOT_DEMONSTRATED` comme une preuve d'absence de risque.
- Une reachability `UNKNOWN` signifie que les éléments disponibles ne permettent pas de conclure.
- Ne pas considérer Syft ou Grype comme des remplacements du pipeline AgenticSBOM.
- Conserver les résultats de scan séparément du code source.
- Utiliser le mode hors ligne lorsque les appels réseau ne sont pas souhaités.

## 13. Résumé des commandes principales

| Action | Commande |
|---|---|
| Installation | `.\scripts\setup.ps1` |
| Activation | `.\.venv\Scripts\Activate.ps1` |
| Tests | `.\scripts\run_tests.ps1` |
| Aide scan | `agenticsbom scan --help` |
| Analyse | `agenticsbom scan --path <chemin>` |
| Rapport | `agenticsbom report --scan-json <chemin>` |
| Version Syft | `syft version` |
| Version Grype | `grype version` |
