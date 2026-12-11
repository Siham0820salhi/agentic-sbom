# Guide de démonstration

Toutes les commandes à taper, dans l'ordre, avec ce que chacune fait et ce que vous
devez voir à l'écran. Prévoir **environ 10 minutes** pour la démonstration complète.

> **À faire la veille** : exécuter une fois les étapes 1 à 5, pour que l'installation
> soit déjà faite et que le cache réseau soit chaud. Le jour J, vous repartez de
> l'étape 6.

---

## Les quatre fichiers à avoir ouverts

| Fichier | Rôle |
|---|---|
| `PRESENTATION.pptx` | Les 19 diapositives + 6 annexes. **Mode Présentateur** : les notes donnent la phrase d'attaque, la phrase de sortie et les réponses aux questions attendues. |
| `RAPPORT.docx` | Le rapport de projet, 14 chapitres |
| Navigateur sur `http://localhost:8501` | Le tableau de bord, déjà démarré |
| PowerShell dans le dépôt | Pour la démonstration |

Régénérer la présentation après un nouveau scan : `python scripts/build_presentation.py`.
Les chiffres des diapositives sont relus dans `evaluation/results/` — ils ne sont jamais
saisis à la main.

---

## Avant de commencer

Ouvrir **PowerShell** et se placer dans le dépôt :

```powershell
cd C:\Users\REDIA\agentic-sbom
```

Si PowerShell refuse d'exécuter les scripts, l'autoriser **pour cette fenêtre
seulement** :

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

*Pourquoi* : Windows bloque les scripts par défaut. `-Scope Process` limite
l'autorisation à la fenêtre courante ; rien n'est modifié durablement sur la machine.

---

## 1. Installation depuis zéro

```powershell
.\scripts\setup.ps1
```

*Ce que ça fait* : vérifie que Python 3.11 est présent, crée l'environnement virtuel
`.venv`, installe le projet en mode éditable avec ses dépendances, copie `.env.example`
vers `.env`, puis lance toute la suite de tests.

*Ce que vous devez voir* :

```
Dépôt : C:\Users\REDIA\agentic-sbom
Interpréteur : Python 3.11.9
Installation du projet et de ses outils de test
1231 passed, 1 skipped
Installation terminée.
```

*Si Python 3.11 manque* : `winget install --id Python.Python.3.11 -e`, puis fermer et
rouvrir PowerShell.

Le script est **idempotent** : le relancer ne casse rien.

---

## 2. Montrer que tout est testé

```powershell
.\scripts\run_tests.ps1
```

*Ce que ça fait* : exécute les 1384 tests. Les tests marqués `live`, qui appellent un
service réseau réel, sont **exclus par défaut** — aucun appel ne part par accident.

*Ce que vous devez voir* : `1380 passed, 1 skipped, 3 deselected`. Le test ignoré indique son motif :
la création d'un lien symbolique demande des droits administrateur.

Pour montrer un domaine précis :

```powershell
.\scripts\run_tests.ps1 tests\security
```

*Ce que ça fait* : n'exécute que les 191 tests de sécurité — nettoyage des textes non
fiables, masquage des secrets, validation des chemins Windows, filtrage des fichiers
reçus.

```powershell
.\scripts\run_tests.ps1 tests\architecture -Detailed
```

*Ce que ça fait* : affiche test par test les **44 règles d'architecture**. Elles
vérifient que le réseau ne passe que par un seul fichier, que les variables
d'environnement ne sont lues qu'à un seul endroit, qu'aucun `eval` ni `pickle`
n'existe, et qu'aucun caractère invisible ne se cache dans le code source.

---

## 3. La démonstration principale : analyser un vrai projet

```powershell
.\scripts\run_scan.ps1 -Path .\evaluation\corpus\webapp -ScanId demo
```

*Ce que ça fait* : lance le pipeline complet des cinq agents sur un vrai projet Python.
L'agent 1 lit `requirements.txt` et construit le SBOM, l'agent 2 interroge **OSV.dev en
direct** et vérifie chaque version avec les règles PEP 440, l'agent 3 analyse les imports
du code par arbre syntaxique, l'agent 4 construit les corrections et applique les règles
de priorité, l'agent 5 produit les faits et les exports.

*Durée* : environ 20 à 30 secondes (le temps des appels réseau).

*Ce que vous devez voir* :

```
status            : COMPLETED_PARTIAL
components        : 6 (6 direct, 0 transitive)
alerts by presence: 77
after reachability: 10
reachability      : {'REACHABLE': 0, 'NOT_DEMONSTRATED': 67, 'UNKNOWN': 0, 'POTENTIALLY_USED': 10}
priority          : {'CRITICAL': 1, 'HIGH': 3, 'MEDIUM': 1, 'LOW': 45, 'UNKNOWN': 27}
written to        : ...\output\scans\demo\scan.json
CycloneDX SBOM    : ...\output\scans\demo\sbom.cdx.json
rapport HTML      : ...\output\scans\demo\rapport.html
rapport PDF       : ...\output\scans\demo\rapport.pdf
```

**Les deux lignes à commenter devant le jury :**

- `alerts by presence: 77` → ce que rapporterait un scanner classique ;
- `after reachability: 10` → ce qui reste à examiner une fois l'usage réel pris en compte.

**La ligne à expliquer avant qu'on vous la reproche :** `COMPLETED_PARTIAL` n'est pas un
échec. C'est la règle du système : il refuse de déclarer une analyse complète tant que
toutes les sources prévues ne sont pas interrogées. Ici seule OSV l'a été ; NVD peut
être ajoutée avec `--nvd` (étape 9 bis).

**Et `REACHABLE: 0` est volontaire** : l'analyse est au niveau du paquet. Affirmer
l'atteignabilité demanderait de démontrer que la fonction vulnérable est appelée.

---

## 4. Le rapport généré automatiquement

```powershell
start .\output\scans\demo\rapport.pdf
```

*Ce que ça fait* : ouvre le rapport produit par le scan, au format **PDF** — page de
garde, 7 sections en français, figures, plan cliquable et pagination « page x sur y ».
Le même rapport existe en HTML (`start .\output\scans\demo\rapport.html`) pour une
consultation à l'écran.

*Sur la page de garde* : le statut d'exécution, une empreinte des données, et la phrase
« Aucune partie de ce document n'a été rédigée par un modèle de langage ».

*Points à montrer* :

- l'**encadré de fiabilité** en haut : statut, qualité du SBOM, « aucun appel à un
  modèle de langage », niveau d'analyse ;
- la **figure 1**, qui compare les alertes avant et après atteignabilité ;
- la phrase **« Déprioriser n'est pas écarter »** sous la figure ;
- la section 5, où chaque ligne porte **la règle de priorité appliquée** ;
- la section 6, qui liste les limites de l'analyse.

*Le détail qui compte* : si la couverture de l'analyse est partielle, un bandeau
**« COUVERTURE PARTIELLE »** est répété **sur chaque page**. Une page imprimée seule,
détachée du rapport, continue donc d'annoncer ses limites.

*Déterminisme* : deux générations sur les mêmes données donnent deux fichiers
identiques octet pour octet. On peut donc prouver qu'un rapport n'a pas été retouché :

```powershell
Get-FileHash .\output\scans\demo\rapport.pdf
agenticsbom report --scan-json .\output\scans\demo\scan.json
Get-FileHash .\output\scans\demo\rapport.pdf     # la meme empreinte
```

---

## 5. Le SBOM au format standard

```powershell
start .\output\scans\demo\sbom.cdx.json
```

*Ce que ça fait* : ouvre le SBOM au format **CycloneDX 1.5**, le standard de l'OWASP.

*Ce qu'il contient* : les composants avec leur PURL, le **graphe de dépendances**, les
vulnérabilités avec leur notation CVSS, et l'**état VEX** de chacune.

*Point à montrer* : tous les états VEX sont `in_triage`. Le système n'émet **jamais**
`not_affected`, parce qu'il ne peut pas le démontrer.

---

## 6. Le tableau de bord

```powershell
.\scripts\run_dashboard.ps1
```

*Ce que ça fait* : démarre le tableau de bord Streamlit et ouvre le navigateur sur
`http://localhost:8501`. Il s'affiche en **thème sombre** ; le thème clair reste
accessible par le menu ⋮ → *Settings* → *Appearance*.

*La règle d'architecture* : le tableau de bord **n'exécute jamais le graphe dans son
propre processus** et **ne contient aucun client de modèle de langage**. Lancer une
analyse depuis l'interface reste possible : elle démarre un **processus séparé**, et
affiche la commande exacte qu'elle exécute. De même, elle ne fabrique pas le PDF, elle
le **demande** au même exécutable. Un test d'imports vérifie ces deux points.

*Parcours conseillé (2 minutes)* :

| Page | Ce qu'on y montre |
|---|---|
| **Analyser un projet** | Saisir un dossier, lancer l'analyse ; montrer la commande affichée et le refus d'un nom contenant `..` |
| **Vue d'ensemble** | Les 5 indicateurs, dont « alertes par présence » contre « alertes à examiner » |
| **SBOM** | La qualité calculée et ses limites, la table des composants |
| **Vulnérabilités** | Le filtre par atteignabilité ; montrer que « Non démontré » est **visible par défaut** |
| **Atteignabilité** | Sélectionner un résultat : son statut, sa preuve `fichier:ligne`, son périmètre analysé et ses limites |
| **Remédiation** | Les règles de priorité ; la commande est affichée **en lecture seule** |
| **Traçabilité** | Les sources interrogées, celles qui ne le sont pas, les compteurs |

*Dans la barre de gauche* : les quatre fichiers produits sont téléchargeables — rapport
PDF, rapport HTML, SBOM CycloneDX et données brutes. Si une analyse ancienne n'a pas de
PDF, un bouton le demande au moteur.

*Pour arrêter* : `Ctrl+C` dans PowerShell.

---

## 7. L'évaluation scientifique

```powershell
python evaluation\run_evaluation.py
```

*Ce que ça fait* : analyse les **4 projets du corpus** et produit les tableaux de
comparaison entre configuration A (présence) et configuration B (atteignabilité).

*Durée* : environ 3 minutes — le projet `bigapp` a 20 dépendances et déclenche beaucoup
d'appels OSV.

> **Conseil** : ne lancez pas cette commande en direct devant le jury si le temps est
> compté. Les résultats sont déjà dans `evaluation\results\RESULTS.md` et le rapport les
> contient. Lancez-la plutôt si on vous demande de prouver la reproductibilité.

*Ce que vous devez voir* :

```
| Project   | Components | A: alerts by presence | B: still to look at | Reduction |
| bigapp    | 20         | 352                   | 87                  | 75 %      |
| cleanproj | 1          | 4                     | 4                   | 0 %       |
| dataproc  | 5          | 176                   | 22                  | 88 %      |
| webapp    | 6          | 77                    | 10                  | 87 %      |
| total     |            | 609                   | 123                 | 80 %      |
```

**La ligne la plus importante est `cleanproj` à 0 %.** C'est le projet témoin : son
unique dépendance est utilisée, donc aucune alerte ne peut être déclassée. Cette ligne
prouve que la méthode ne réduit pas aveuglément.

---

## 8. Le rapport de projet

```powershell
python scripts\build_report.py
start .\RAPPORT.html
```

*Ce que ça fait* : régénère le rapport académique — page de garde, sommaire,
10 chapitres, 3 figures — à partir des résultats du corpus.

*Point à souligner* : **aucun chiffre du rapport n'est écrit à la main.** Ils sont lus
dans `evaluation\results\*.json`. Un chiffre faux ne pourrait venir que d'un scan faux.

*Pour le PDF* : `Ctrl+P`, « Enregistrer au format PDF ».

---

## 9. Démonstration sans réseau (secours)

Si le wifi de la salle ne fonctionne pas :

```powershell
$env:AGENTICSBOM_OFFLINE = "true"
.\scripts\run_scan.ps1 -Path .\evaluation\corpus\webapp -ScanId hors-ligne
```

*Ce que ça fait* : le client HTTP répond proprement « hors ligne » au lieu de planter.
Le scan se termine avec un SBOM complet, zéro vulnérabilité et un statut partiel — ce
qui montre que le système **dit ce qu'il n'a pas pu faire** plutôt que de conclure à
tort.

Pour revenir au mode normal :

```powershell
Remove-Item Env:\AGENTICSBOM_OFFLINE
```

Et dans tous les cas, les résultats de l'évaluation sont déjà enregistrés dans
`evaluation\results\` : le tableau de bord et le rapport fonctionnent sans réseau.

---

## 9 bis. Montrer NVD (optionnel)

```powershell
.\.venv\Scripts\agenticsbom.exe scan --path .\evaluation\corpus\cleanproj --allow-any-path --scan-id nvd --nvd --nvd-max 4
```

*Ce que ça fait* : ajoute l'interrogation de **NVD** (la base du NIST) en plus d'OSV.
Chaque vulnérabilité reçoit alors **deux notations CVSS** — celle d'OSV et celle du
NIST — et les correspondances CPE.

*Pourquoi ce n'est pas activé par défaut* : sans clé d'API, NVD limite à **5 requêtes
par 30 secondes**. Enrichir 77 avis prendrait huit minutes. L'option est donc explicite
et plafonnée, et le rapport dit combien d'avis ont été enrichis sur combien.

*Ce que vous devez pouvoir montrer dans `scan.json`* :

```
sources de l'avis : ['OSV', 'NVD']
notations CVSS    : [('OSV', 5.3, '3.1'), ('NVD/...', 5.3, '3.1')]
```

C'est la démonstration que les deux sources **coexistent** : la note d'OSV n'est jamais
écrasée par celle de NVD.

---

## 10. Questions probables du jury, et où est la réponse

| Question | Réponse courte | Où le montrer |
|---|---|---|
| « Pourquoi le statut est-il toujours *partial* ? » | Le système refuse de dire « complet » tant que GHSA, EPSS et KEV ne sont pas interrogés. OSV, NVD et Grype le sont. | Page **Traçabilité** du tableau de bord |
| « Pourquoi aucune vulnérabilité *Atteignable* ? » | L'analyse est au niveau du paquet : on voit l'import, pas l'appel de la fonction vulnérable. Affirmer l'atteignabilité serait une surinterprétation. | `docs\limitations.md` §2 |
| « *Non démontré*, ça veut dire que c'est sûr ? » | Non. Ça veut dire qu'aucun chemin d'usage n'a été démontré **dans le périmètre examiné**. Le statut « non affecté » n'existe pas dans le système. | Page **Atteignabilité**, détail d'un résultat |
| « Vous avez supprimé 80 % des alertes ? » | Non, déplacé. Toutes les alertes restent dans le rapport, classées par priorité. | Section 5 du rapport généré |
| « Est-ce de la précision et du rappel ? » | Non. Il n'y a pas de vérité terrain indépendante : c'est un changement de priorisation, pas une mesure d'exactitude. | Rapport §8.1 |
| « Où intervient l'IA ? » | Le code décide ; le modèle n'arbitre qu'entre options construites par le code. Dans la version présentée, **aucun modèle n'est appelé** : le mode déterministe est complet. | Rapport §3.1, `src\agenticsbom\prompts\` |
| « Comment sait-on que le code est honnête ? » | Les règles sont vérifiées par des tests : statut inexistant, commandes en liste blanche, secrets masqués, couches imposées. | `.\scripts\run_tests.ps1 tests\architecture -Detailed` |
| « Et si un avis contient une injection de prompt ? » | Les données externes sont nettoyées et encadrées, et la balise de clôture est neutralisée pour qu'un texte ne puisse pas sortir de son cadre. | `.\scripts\run_tests.ps1 tests\security\test_untrusted.py -Detailed` |
| « Ça marche sur npm ? » | Non. PyPI uniquement. Les autres écosystèmes renvoient « indéterminé », jamais une supposition. | `docs\limitations.md` §1 |
| « Le sujet demandait Syft et Grype » | Non implémentés, et c'est écrit noir sur blanc dans le rapport (tableau 6) et dans `FEATURES.md`. L'inventaire est lu depuis les fichiers de dépendances ; aucune référence externe n'a pu être produite. | Rapport §8.3 |
| « Et NVD ? » | Implémenté et testé, activable par `--nvd`. Désactivé par défaut à cause de la limite de 5 requêtes / 30 s sans clé. | Étape 9 bis de ce guide |

---

## Récapitulatif : les 6 commandes du jour J

```powershell
cd C:\Users\REDIA\agentic-sbom
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

.\scripts\run_tests.ps1                                              # 1. tout est testé
.\scripts\run_scan.ps1 -Path .\evaluation\corpus\webapp -ScanId demo # 2. analyse réelle
start .\output\scans\demo\rapport.html                               # 3. rapport généré
start .\output\scans\demo\sbom.cdx.json                              # 4. SBOM CycloneDX
.\scripts\run_dashboard.ps1                                          # 5. tableau de bord
start .\RAPPORT.html                                                 # 6. rapport de projet
```
