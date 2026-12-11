# Limites de l'analyse

Ce document liste ce que le projet **ne** fait pas, ou fait de façon incomplète. Il est
destiné à être lu avant les résultats, pas après.

Chaque ligne a été vérifiée contre le code le 2026-12-11. Une limite levée est retirée
d'ici ; l'état complet, avec sa preuve, est dans [`FEATURES.md`](../FEATURES.md).

## 1. Portée de la détection

| Limite | Conséquence |
|---|---|
| **Deux sources : OSV.dev et NVD** | GHSA, Grype, EPSS et KEV ne sont pas interrogés. Une vulnérabilité absente de ces deux bases n'est pas vue. Tout scan est donc `COMPLETED_PARTIAL`, par la règle du projet, et jamais `COMPLETED`. |
| **NVD est désactivée par défaut** | Elle ne s'active qu'avec `--nvd`, parce qu'elle limite à 5 requêtes par 30 secondes sans clé d'API. Elle est de plus plafonnée à 10 avis par scan, et un avis sans alias CVE ne peut pas être enrichi. L'évaluation publiée n'utilise donc **qu'OSV**. |
| **Aucun enrichissement d'exploitabilité** | EPSS (probabilité d'exploitation) et KEV (catalogue des vulnérabilités activement exploitées) ne sont pas récupérés : les champs existent dans les contrats, aucun client ne les remplit. La priorité ne tient compte que du score CVSS et de l'atteignabilité. |
| **PyPI uniquement** | npm, Debian, Alpine, Docker ne sont pas analysés. La comparaison de versions suit PEP 440 ; les plages SemVer et Git renvoient `UNDETERMINED`, jamais une supposition. |
| **CVSS 4.0 non calculé** | Sa formule est une table de correspondance, pas une équation. Un vecteur v4 est conservé comme donnée, sans score, plutôt qu'approximé. |

## 2. Portée de l'atteignabilité

**L'analyse est au niveau du paquet, pas de la fonction.** Le système constate qu'un
paquet est importé par le code analysé ; il ne démontre pas que la fonction vulnérable
est appelée.

Conséquence directe : le statut **`REACHABLE` n'est jamais produit**. Le meilleur
résultat possible est `POTENTIALLY_USED`. Affirmer l'atteignabilité à partir d'un simple
import serait exactement la surinterprétation que ce projet cherche à éviter.

**`NOT_DEMONSTRATED` ne signifie pas « sûr ».** Il signifie qu'aucun chemin d'usage n'a
été démontré dans le périmètre examiné. Le statut `NOT_AFFECTED` n'existe pas dans les
contrats du projet.

L'analyse est **statique** et manque donc :

- les imports dynamiques (`importlib`, `__import__`, chargement de greffons) ;
- la réflexion et le code généré ;
- l'usage par une dépendance transitive que notre graphe ne connaît pas ;
- le code non Python (templates, scripts, configuration).

## 3. Noms de paquets et noms d'import

Une distribution s'installe sous un nom et s'importe sous un autre (`PyYAML` → `yaml`).
Trois niveaux, du plus sûr au moins sûr :

1. une table d'alias maintenue, pour les cas connus ;
2. la convention habituelle (`-` et `.` deviennent `_`), **marquée comme convention** et
   non comme un fait ;
3. sinon rien, et l'atteignabilité reste `UNKNOWN`.

Un nom obtenu par convention est signalé dans les limites du finding. La table d'alias
compte **18 entrées** : un paquet absent de la table et dont le nom d'import ne suit pas
la convention produira un faux `NOT_DEMONSTRATED`.

## 4. Qualité du SBOM

| Fichier lu | Versions | Graphe transitif |
|---|---|---|
| `uv.lock`, `poetry.lock` | exactes | oui |
| `requirements.txt` | exactes seulement si épinglées avec `==` | **non** |
| `pyproject.toml` | contraintes déclarées, non résolues | **non** |

Sans fichier de verrouillage, les dépendances transitives sont **inconnues**, pas
absentes. Aucun résolveur n'est exécuté et aucun paquet n'est installé : le code du
projet analysé n'est **jamais exécuté ni importé**.

## 5. Priorisation

La priorité est **ordinale et auditable** : chaque élément porte l'identifiant de la
règle qui s'est appliquée et les faits qu'elle a utilisés. Il n'existe **aucun score de
sécurité global**, qui donnerait une fausse précision.

Les huit règles sont un choix de conception, pas un standard. Deux points assumés :

- `NOT_DEMONSTRATED` ne tombe jamais au poids nul : avec un CVSS critique, la priorité
  reste `MEDIUM` (règle `R6`), et non `LOW` ;
- l'absence de score donne `UNKNOWN` (règle `R8`), jamais `LOW` : ne pas savoir n'est pas
  une bonne nouvelle.

## 6. Remédiation

Les commandes sont **proposées, jamais exécutées**, et chacune doit passer une liste
blanche stricte vérifiée par le contrat. Le système n'écrit jamais dans le dépôt
analysé.

Les **contraintes du projet ne sont pas résolues** : aucun résolveur n'est lancé, donc
`constraints_verified` vaut `None` et chaque élément demande une validation humaine. Une
mise à jour majeure l'exige également.

## 7. Portée de l'évaluation

**La limite la plus importante de ce travail.** La question de recherche porte sur les
dépendances **transitives**. Or les quatre projets du corpus déclarent leurs dépendances
dans un `requirements.txt`, qui ne porte aucun graphe transitif. Les quatre analyses
publiées comptent donc **zéro dépendance transitive** :

| Projet | Directes | Transitives |
|---|---|---|
| bigapp | 20 | **0** |
| webapp | 6 | **0** |
| dataproc | 5 | **0** |
| cleanproj (témoin) | 1 | **0** |

Le mécanisme de graphe transitif est implémenté et couvert par des tests sur `uv.lock`
et `poetry.lock`, mais il **n'a pas été exercé par l'évaluation**. L'hypothèse H2, qui
porte sur les chemins de dépendances, n'est donc **pas testée** par les résultats
publiés. Ce qui est mesuré est l'effet de l'atteignabilité sur des dépendances
**directes**.

Les autres limites de l'évaluation :

- **4 projets** construits pour l'exercice, et non 6 à 8 projets réels annotés comme le
  protocole d'origine le prévoyait. Leur composition — beaucoup de dépendances déclarées,
  peu importées — favorise mécaniquement une forte dépriorisation.
- **Pas de vérité terrain indépendante** : la comparaison porte sur deux lectures du
  même scan (présence contre atteignabilité), pas sur une référence externe. On ne peut
  donc calculer ni précision ni rappel au sens strict.
- **Aucune comparaison avec Grype** n'a été exécutée.
- Le chiffre de « réduction » mesure un **changement de priorisation**, pas une
  élimination de faux positifs. Les alertes dépriorisées restent dans le rapport.

## 8. Ce qui est conçu mais non implémenté

**Aucun modèle de langage n'est appelé.** Les cinq prompts d'agents existent et sont
testés contre les schémas, mais le pipeline tourne entièrement en mode déterministe. La
résistance sémantique à l'injection d'invite n'est donc pas mesurée : seules les parades
de niveau contrat et de nettoyage de texte sont vérifiées.

| Non implémenté | État |
|---|---|
| **Stockage SQLite** (`storage/`) | Le paquet n'existe pas. Les analyses sont des fichiers dans `output/scans/`. Aucun historique, aucune comparaison entre deux analyses d'un même projet. |
| **Worker permanent et file d'attente** | `worker/service.py` lance une analyse à la demande, en sous-processus, et **attend sa fin** : l'interface est bloquée pendant l'analyse. Ni file d'attente, ni suivi d'avancement, ni reprise après interruption. |
| **Sous-graphe A3 en boucle** | L'affinage itératif de l'atteignabilité est conçu (`docs/step7`) et non implémenté. Le graphe, ses routeurs, ses interruptions et ses points de reprise le sont. |
| **Connecteurs GHSA, Grype, EPSS, KEV ; Syft** | Non implémentés. Ce sont eux qui empêchent un scan d'atteindre `COMPLETED`. |
| **Empreinte SHA-256 affichée** | Le rapport PDF est déterministe et son empreinte est vérifiable à la main, mais l'interface ne l'affiche pas. |
| **Pages avancées du tableau de bord** | Comparaison de deux analyses, page d'évaluation, réglages : conçues (`docs/step8`), non implémentées. |

## 9. Ce qui est implémenté mais vérifié de façon incomplète

| Fonctionnalité | Ce qui n'est pas vérifié |
|---|---|
| Reprise après **redémarrage du processus** | La reprise est vérifiée en cours de processus. Une reprise avec une nouvelle connexion SQLite et un nouveau graphe n'a pas été reproduite sous Windows. |
| Lecture d'un point de reprise **écrit avant une modification de contrat** | Non couvert : un contrat modifié après l'écriture d'un point de reprise peut le rendre illisible. |
| Protection contre les **liens symboliques** | Vérifiée sur une jonction Windows réelle, mais pas sur un lien symbolique : le test correspondant s'ignore faute de droits administrateur. |
| Rendu **visuel** du rapport et du tableau de bord | Les tests lisent le texte extrait et la structure, jamais les pixels. Un défaut purement visuel passerait. |
| Format réel des réponses **OSV** | Confronté à de vraies réponses pendant l'évaluation, mais aucune réponse enregistrée n'est versionnée comme fixture. |
