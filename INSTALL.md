# Installation sur une machine neuve

Guide complet pour quelqu'un qui n'a **rien** : ni le projet, ni Python, ni Git.
Chaque commande est expliquée. Compter **15 minutes**, dont 10 d'attente.

Testé sur Windows 11 avec PowerShell. Pour Linux ou macOS, voir la section 8.

---

## 1. Installer Git et Python 3.11

Ouvrir **PowerShell** (touche Windows, taper « powershell », Entrée) et lancer :

```powershell
winget install --id Git.Git -e --accept-source-agreements --accept-package-agreements
winget install --id Python.Python.3.11 -e --accept-source-agreements --accept-package-agreements
```

*Ce que ça fait* : `winget` est le gestionnaire de paquets intégré à Windows. `-e`
demande une correspondance exacte de l'identifiant, pour ne pas installer un paquet au
nom voisin. Les deux options `--accept-*` évitent les questions interactives.

**Fermer et rouvrir PowerShell.** C'est indispensable : les nouveaux programmes ne sont
visibles qu'au prochain démarrage du terminal.

Vérifier :

```powershell
git --version
py -3.11 -V
```

Vous devez voir une version de Git et `Python 3.11.x`. Si `py -3.11` répond
« No suitable Python runtime found », c'est que PowerShell n'a pas été rouvert.

> **Pourquoi exactement 3.11 ?** Le projet est validé sur cette version. Il fonctionne
> probablement sur 3.12, mais alors la ligne « environnement de validation » de
> `FEATURES.md` ne serait plus exacte, et ce fichier a pour règle de ne jamais mentir.

---

## 2. Récupérer le projet

```powershell
cd $HOME
git clone https://github.com/Siham0820salhi/agentic-sbom.git
cd agentic-sbom
```

*Ce que ça fait* : `cd $HOME` se place dans votre dossier personnel, `git clone`
télécharge le dépôt, `cd` entre dedans. Toutes les commandes suivantes supposent que
vous êtes dans ce dossier.

Vérifier que vous êtes au bon endroit :

```powershell
Get-Location
Get-ChildItem
```

Vous devez voir `README.md`, `DEMO.md`, `pyproject.toml`, `src`, `tests`, `scripts`.

---

## 3. Autoriser les scripts

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

*Ce que ça fait* : Windows bloque l'exécution des scripts `.ps1` par défaut.
`-Scope Process` limite l'autorisation à **cette fenêtre PowerShell uniquement** :
rien n'est modifié durablement sur la machine, et l'autorisation disparaît à la
fermeture.

À refaire à chaque nouvelle fenêtre.

---

## 4. Installation automatique

```powershell
.\scripts\setup.ps1
```

*Ce que ça fait*, en cinq étapes :

1. vérifie que Python 3.11 est présent ;
2. crée l'**environnement virtuel** `.venv` — un Python isolé, propre au projet, pour
   que les bibliothèques installées n'affectent rien d'autre sur la machine ;
3. installe le projet en **mode éditable** avec toutes ses dépendances ;
4. copie `.env.example` vers `.env` (aucune clé n'est nécessaire) ;
5. lance la suite de tests complète.

*Durée* : 3 à 5 minutes, surtout le téléchargement des bibliothèques.

*Ce que vous devez voir à la fin* :

```
Dépôt : C:\Users\...\agentic-sbom
Interpréteur : Python 3.11.9
Installation du projet et de ses outils de test
Fichier .env créé à partir de .env.example (aucune clé n'est requise)

Exécution de la suite de tests
1231 passed, 1 skipped
Installation terminée.
```

Le script est **idempotent** : le relancer ne casse rien.

<details>
<summary>Faire la même chose à la main, si le script échoue</summary>

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
Copy-Item .env.example .env
pytest -q
```
</details>

---

## 5. Activer l'environnement

À chaque nouvelle session de travail :

```powershell
.\.venv\Scripts\Activate.ps1
```

*Ce que ça fait* : met le Python du projet en tête du `PATH`. Vous devez voir `(.venv)`
apparaître au début de l'invite. Sans cela, `pytest` ou `agenticsbom` seraient
introuvables, ou pire, utiliseraient le Python du système.

Pour sortir : `deactivate`.

---

## 6. Vérifier que tout marche

### 6.1 Les tests

```powershell
pytest -q
```

*Ce que ça fait* : exécute les **1384 tests**. Les tests marqués `live`, qui appellent un
service réseau réel, sont exclus par défaut — aucun appel ne part par accident.

*Attendu* : `1380 passed, 1 skipped, 3 deselected`. Les 3 écartés sont marqués `live` : ils lancent Syft et Grype. Le test ignoré indique son motif : créer un lien
symbolique demande des droits administrateur sous Windows.

Pour voir le détail d'un domaine :

```powershell
pytest tests\security -v        # 191 tests de sécurité
pytest tests\architecture -v    # 44 règles d'architecture
pytest tests\orchestration -q   # 232 tests du graphe multi-agents
```

### 6.2 Une analyse réelle

```powershell
agenticsbom scan --path .\evaluation\corpus\webapp --allow-any-path --scan-id demo
```

*Ce que ça fait* : lance le pipeline des cinq agents sur un vrai projet Python et
**interroge OSV.dev en direct**. Nécessite une connexion internet.

*Durée* : 20 à 30 secondes.

*Attendu* :

```
status            : COMPLETED_PARTIAL
components        : 6 (6 direct, 0 transitive)
alerts by presence: 77
after reachability: 10
written to        : ...\output\scans\demo\scan.json
CycloneDX SBOM    : ...\output\scans\demo\sbom.cdx.json
rapport HTML      : ...\output\scans\demo\rapport.html
```

Trois fichiers sont produits : les **données complètes** (`scan.json`), le **SBOM au
format standard** CycloneDX 1.5 (`sbom.cdx.json`) et le **rapport lisible**
(`rapport.html`).

> `--allow-any-path` désactive le contrôle des dossiers autorisés. Sans cette option,
> il faut d'abord déclarer les racines permises :
> `$env:AGENTICSBOM_ALLOWED_SCAN_ROOTS = "C:\projets"`.

Pour enrichir avec **NVD** (plus lent : NVD limite à 5 requêtes par 30 secondes sans
clé) :

```powershell
agenticsbom scan --path .\evaluation\corpus\cleanproj --allow-any-path --nvd --nvd-max 5
```

### 6.3 Ouvrir le rapport généré

```powershell
start .\output\scans\demo\rapport.pdf
```

*Ce que ça fait* : ouvre le **rapport PDF** — page de garde, 7 sections en français,
figures, plan cliquable, pagination « Page x sur y ». Si la couverture de l'analyse est
partielle, un bandeau le rappelle **sur chaque page**.

Le même rapport existe en HTML pour une consultation à l'écran :
`start .\output\scans\demo\rapport.html`.

Pour régénérer les rapports d'un scan existant, sans refaire l'analyse :

```powershell
agenticsbom report --scan-json .\output\scans\demo\scan.json
```

### 6.4 Syft, un second avis sur l'inventaire (facultatif)

Syft est l'outil d'inventaire demandé par le sujet. Il est **facultatif** : le projet
fonctionne sans lui, et l'ignore proprement s'il est absent.

```powershell
winget install --id Anchore.Syft --exact --accept-package-agreements --accept-source-agreements
```

**Fermez puis rouvrez PowerShell** : winget modifie le `PATH`, et un terminal déjà
ouvert ne le voit pas. Vérifiez :

```powershell
syft version
```

Puis relancez une analyse en demandant la comparaison :

```powershell
agenticsbom scan --path .\evaluation\corpus_locked\webapp --scan-id syft-essai --allow-any-path --syft
```

La dernière ligne affichée compare les deux inventaires :

```
syft 1.57.2  : 27 composants, 18 en commun, 0 seulement ici, 9 seulement chez syft
```

*Comment la lire* : les 18 composants de notre SBOM sont **tous** retrouvés par Syft.
Les 9 de plus sont les résolutions conditionnelles qu'un `uv.lock` porte pour plusieurs
versions de Python, le projet lui-même et le fichier de verrouillage. Aucun des deux
inventaires n'est déclaré juste : l'écart est affiché, pas arbitré.

Syft **n'influence aucun résultat d'analyse**. Aucune vulnérabilité ne dépend de lui.

### 6.5 Le tableau de bord

```powershell
.\scripts\run_dashboard.ps1
```

*Ce que ça fait* : démarre Streamlit et ouvre `http://localhost:8501`. L'interface
s'affiche en **thème sombre** ; le thème clair reste accessible par le menu ⋮ →
*Settings* → *Appearance*.

Sept pages : **Analyser un projet**, Vue d'ensemble, SBOM, Vulnérabilités,
Atteignabilité, Remédiation, Traçabilité.

La page « Analyser un projet » permet de tester un projet **sans passer par la ligne de
commande** : indiquez son dossier, donnez un nom à l'analyse, lancez. L'interface
affiche la commande exacte qu'elle exécute, puis la sortie du scan.

Le tableau de bord **n'exécute jamais l'analyse dans son propre processus** et
**n'appelle aucun modèle de langage** : il démarre un processus séparé, exactement
comme vous le feriez depuis un terminal. Les quatre fichiers produits (PDF, HTML, SBOM,
données brutes) se téléchargent depuis la barre de gauche.

*Pour l'arrêter* : `Ctrl+C` dans PowerShell.

> S'il affiche « Aucun scan trouvé », c'est que l'étape 6.2 n'a pas été faite.

### 6.6 L'évaluation complète

```powershell
python evaluation\run_evaluation.py
```

*Ce que ça fait* : analyse les 4 projets du corpus et produit les tableaux de
comparaison dans `evaluation\results\RESULTS.md`.

*Durée* : environ 3 minutes — le projet `bigapp` a 20 dépendances.

### 6.7 Les rapports de projet

```powershell
python scripts\build_report.py        # version HTML
python scripts\build_report_docx.py   # version Word
```

*Ce que ça fait* : régénère le rapport académique — page de garde, sommaire,
10 chapitres, figures — à partir des résultats du corpus. **Aucun chiffre n'est écrit à
la main** : tous sont lus dans `evaluation\results\*.json`.

Résultat : `RAPPORT.html` et `RAPPORT.docx` à la racine du dépôt.

> Dans Word, faire un clic droit sur le sommaire puis « Mettre à jour les champs »
> (ou **F9**) pour remplir la table des matières.

---

## 7. Problèmes fréquents

| Symptôme | Cause | Solution |
|---|---|---|
| `impossible de charger le fichier ... ps1` | Windows bloque les scripts | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` |
| `py -3.11` : *No suitable Python runtime* | PowerShell pas rouvert après l'installation | Fermer et rouvrir PowerShell |
| `agenticsbom : terme non reconnu` | Environnement non activé | `.\.venv\Scripts\Activate.ps1` |
| `pytest : terme non reconnu` | Idem | Idem |
| Le scan reste bloqué | Pas de connexion internet | `$env:AGENTICSBOM_OFFLINE = "true"` pour un scan hors ligne |
| `ModuleNotFoundError: agenticsbom` | Projet non installé | `pip install -e ".[dev]"` |
| Caractères accentués cassés dans un script | Fichier `.ps1` sans BOM UTF-8 | Les scripts du dépôt en ont un ; un test le vérifie |
| Le tableau de bord ne s'ouvre pas | Port 8501 déjà pris | `streamlit run dashboard\app.py --server.port 8502` |

---

## 8. Linux et macOS

Le projet est développé et validé sous Windows. Le code Python est portable, mais les
scripts `.ps1` ne le sont pas. Équivalents :

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest -q

agenticsbom scan --path ./evaluation/corpus/webapp --allow-any-path --scan-id demo
streamlit run dashboard/app.py
python evaluation/run_evaluation.py
```

Deux différences connues : les tests de chemins propres à Windows (noms réservés,
jonctions) s'ignorent d'eux-mêmes, et `FEATURES.md` ne garantit rien hors Windows.

---

## 9. Résumé : la séquence complète

```powershell
# une seule fois
winget install --id Git.Git -e
winget install --id Python.Python.3.11 -e
# fermer et rouvrir PowerShell
cd $HOME
git clone https://github.com/Siham0820salhi/agentic-sbom.git
cd agentic-sbom
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\setup.ps1

# à chaque session
.\.venv\Scripts\Activate.ps1
pytest -q
agenticsbom scan --path .\evaluation\corpus\webapp --allow-any-path --scan-id demo
start .\output\scans\demo\rapport.html
.\scripts\run_dashboard.ps1
```

Pour la démonstration devant le jury, suivre **[`DEMO.md`](DEMO.md)**, qui donne les
commandes dans l'ordre avec ce qu'il faut dire à chaque étape.
