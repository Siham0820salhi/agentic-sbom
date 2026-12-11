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

### 7.1 Deux corpus, et ce que chacun permet de dire

L'évaluation porte sur **deux jeux de données**, et il faut savoir lequel on lit.

| Corpus | Description des dépendances | Graphe transitif | Ce qu'il permet |
|---|---|---|---|
| `evaluation/corpus` (référence) | `requirements.txt` | **aucun** | Mesure l'effet de l'atteignabilité sur des dépendances **directes** uniquement |
| `evaluation/corpus_locked` | `uv.lock` | **oui** | Permet seul de parler du risque **transitif** |

Le corpus de référence et ses chiffres publiés (609 avis, 123 à examiner, 80 %) sont
**inchangés**. Le second jeu s'ajoute, il ne remplace rien.

### 7.2 Pourquoi le corpus de référence ne porte aucune transitive

Ce n'est pas une limite du code d'analyse : le mécanisme de graphe est implémenté et
testé. C'est que `requirements.txt` déclare `urllib3`, `idna`, `certifi` et `chardet`,
qui sont en réalité **les dépendances de `requests`**. Le graphe avait été aplati à la
main, et le projet se présentait donc lui-même comme n'ayant que des dépendances
directes.

En reconstruisant le corpus avec un vrai résolveur, un conflit apparaît : `requests==2.19.0`
exige `urllib3>=1.21.1,<1.24` alors que le corpus épingle `urllib3==1.24.1`. `pip`
installait cet ensemble sans se plaindre. Les deux épingles retirées pour rendre la
résolution possible sont consignées dans `evaluation/corpus_locked/locking.json`.

### 7.3 Ce que le corpus verrouillé établit

679 avis, 185 restant à examiner. Mais le chiffre d'ensemble n'est pas le résultat
intéressant : **l'atteignabilité ne traite pas les deux familles de la même façon.**

| Famille | Avis | À examiner | Dépriorisé |
|---|---:|---:|---:|
| Directes | 557 | 123 | **78 %** |
| Transitives | 122 | 62 | **49 %** |

Une dépendance transitive dont le parent est importé est remontée comme
*potentiellement utilisée*, par son chemin de dépendance. La méthode **conserve donc
davantage d'avis transitifs** qu'elle n'en conserve de directs. C'est le comportement
prudent attendu, et c'est un élément de réponse à l'hypothèse H2 — qui reste mesurée
sur quatre projets construits pour l'exercice, et non démontrée.

### 7.4 Les limites qui demeurent

Les autres limites de l'évaluation :

- **4 projets** construits pour l'exercice, et non 6 à 8 projets réels annotés comme le
  protocole d'origine le prévoyait. Leur composition — beaucoup de dépendances déclarées,
  peu importées — favorise mécaniquement une forte dépriorisation.
- Les versions transitives du corpus verrouillé sont celles qu'un résolveur choisit
  aujourd'hui, et non celles qu'un projet réel aurait figées à l'époque de ses
  dépendances directes.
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
| **Connecteurs GHSA, EPSS, KEV** | Non implémentés. Ce sont eux qui empêchent désormais un scan d'atteindre `COMPLETED`. Syft et Grype sont intégrés depuis le 2026-12-11. |
| **Empreinte SHA-256 affichée** | Le rapport PDF est déterministe et son empreinte est vérifiable à la main, mais l'interface ne l'affiche pas. |
| **Pages avancées du tableau de bord** | Comparaison de deux analyses, page d'évaluation, réglages : conçues (`docs/step8`), non implémentées. |

## 8 bis. Syft : ce que l'intégration fait et ne fait pas

Syft est intégré (`--syft`) et **désactivé par défaut**, parce qu'il doit être installé
sur le poste. Son rôle est délibérément limité :

| Fait | Ne fait pas |
|---|---|
| Donne un **second avis** sur l'inventaire, et la comparaison est publiée | Ne remplace jamais le générateur du projet |
| Dit clairement qu'il est absent, et s'arrête | **N'est jamais simulé** : pas de comparaison inventée |
| Sa sortie est nettoyée comme une donnée non fiable | N'influence aucun résultat d'analyse : aucune vulnérabilité ne dépend de lui |

Sur `corpus_locked/webapp`, Syft 1.57.2 confirme **les 18 composants sur 18** de notre
inventaire et en déclare 9 de plus : les résolutions conditionnelles d'un même paquet
que porte `uv.lock` (`cffi` en trois versions), le projet lui-même, et le fichier de
verrouillage. Aucun des deux inventaires n'est déclaré juste : l'écart est documenté,
pas arbitré.

Le processus fils reçoit un **environnement épuré** : il ne voit aucune clé d'API. En
revanche il n'est **pas isolé du réseau** — sous Windows cela demanderait un conteneur.

## 8 ter. Grype : troisième source et référence externe

Grype est intégré (`--grype`), **désactivé par défaut**. Il analyse le SBOM CycloneDX
**que le projet vient de produire**, et non le dossier du projet : les deux analyses
portent ainsi sur exactement les mêmes composants, et un écart de résultats ne peut pas
venir d'un écart d'inventaire.

Sur `corpus_locked/webapp` (Grype 0.122.1) :

| | Avis |
|---|---:|
| Rapportés par le projet (OSV) | 87 |
| Vulnérabilités distinctes derrière ces 87 | **46** |
| Rapportés par Grype | 50 |
| Que Grype voit et pas nous | **1** |
| Que nous voyons et pas Grype | **1** |

**Aucun avis n'est supprimé d'aucun côté.** Le rapprochement se fait sur les
identifiants et leurs alias, jamais sur le nom du paquet : deux avis sur le même paquet
ne sont pas le même avis.

Limite importante : **ce n'est pas une mesure de précision ni de rappel.** Grype n'est
pas une vérité terrain ; c'est un second outil, qui interroge en partie les mêmes bases.
Un avis vu par les deux n'a pas été établi deux fois.

## 8 quater. Le comptage des avis contenait 45 % de doublons

Découvert en branchant Grype. OSV rapporte une même faille sous `GHSA-…` **et** sous
`PYSEC-…`, chacune se déclarant alias de l'autre. Compter les avis revient donc à
compter certaines failles deux fois.

| Corpus | Avis rapportés | Vulnérabilités distinctes | Doublons |
|---|---:|---:|---:|
| Référence | 609 | **333** | 276 (45 %) |
| Verrouillé | 679 | **368** | 311 (46 %) |

Les deux comptages sont publiés, **aucun n'est corrigé en silence**. Le chiffre de 609
reste exact pour ce qu'il mesure : des enregistrements d'avis. Il ne doit simplement pas
être lu comme 609 failles.

**Le taux de dépriorisation n'est pas affecté** : c'est un rapport entre deux comptages
de même nature, et les doublons figurent des deux côtés.

## 8 quinquies. Conformité CycloneDX : ce qui est prouvé

Les documents produits sont validés contre le **schéma officiel** CycloneDX 1.5, et non
seulement vérifiés « c'est du JSON ». Les trois schémas publiés sont versés dans
`tests/fixtures/cyclonedx/` : la vérification reste hors ligne, et ne peut pas changer
d'avis sans que le dépôt ait bougé.

Un validateur qui accepte tout ne prouverait rien. **Sept sondes** cassent volontairement
un document valide — champ obligatoire retiré, format annoncé SPDX, champ inattendu,
type de composant inexistant, numéro de série mal formé, état VEX inventé, sévérité
inventée — et exigent que chacune soit détectée.

Ce que cette validation **ne** prouve pas :

- **le schéma ne contraint pas `specVersion`** : il y accepte n'importe quelle chaîne.
  Déclarer 1.5 est donc vérifié par un test du projet, pas par le schéma ;
- la conformité porte sur la **forme**, jamais sur la justesse des données : un document
  parfaitement conforme peut contenir une version fausse ou un score erroné ;
- le format **autorise** l'état `not_affected`. C'est le projet qui refuse de l'écrire.
  Un test le montre explicitement, pour qu'on ne confonde pas une position avec une
  contrainte du format.

## 9. Ce qui est implémenté mais vérifié de façon incomplète

| Fonctionnalité | Ce qui n'est pas vérifié |
|---|---|
| Reprise après **redémarrage du processus** | La reprise est vérifiée en cours de processus. Une reprise avec une nouvelle connexion SQLite et un nouveau graphe n'a pas été reproduite sous Windows. |
| Lecture d'un point de reprise **écrit avant une modification de contrat** | Non couvert : un contrat modifié après l'écriture d'un point de reprise peut le rendre illisible. |
| Protection contre les **liens symboliques** | Vérifiée sur une jonction Windows réelle, mais pas sur un lien symbolique : le test correspondant s'ignore faute de droits administrateur. |
| Rendu **visuel** du rapport et du tableau de bord | Les tests lisent le texte extrait et la structure, jamais les pixels. Un défaut purement visuel passerait. |
| Format réel des réponses **OSV** | Confronté à de vraies réponses pendant l'évaluation, mais aucune réponse enregistrée n'est versionnée comme fixture. |
