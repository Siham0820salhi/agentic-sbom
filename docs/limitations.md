# Limites de l'analyse

Ce document liste ce que le projet **ne** fait pas, ou fait de façon incomplète. Il est
destiné à être lu avant les résultats, pas après.

## 1. Portée de la détection

| Limite | Conséquence |
|---|---|
| **Une seule source : OSV.dev** | NVD, GHSA, Grype ne sont pas interrogés. Une vulnérabilité absente d'OSV n'est pas vue. Tout scan est donc `COMPLETED_PARTIAL`, par la règle du projet, et jamais `COMPLETED`. |
| **Aucun enrichissement** | EPSS (probabilité d'exploitation) et KEV (catalogue des vulnérabilités activement exploitées) ne sont pas récupérés. La priorité ne tient compte que du score CVSS et de l'atteignabilité. |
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
est courte : un paquet absent de la table et dont le nom d'import ne suit pas la
convention produira un faux `NOT_DEMONSTRATED`.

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

Les règles sont un choix de conception, pas un standard. Deux points assumés :

- `NOT_DEMONSTRATED` ne tombe jamais au poids nul : avec un CVSS critique, la priorité
  reste `MEDIUM` ;
- l'absence de score donne `UNKNOWN`, jamais `LOW` : ne pas savoir n'est pas une bonne
  nouvelle.

## 6. Remédiation

Les commandes sont **proposées, jamais exécutées**, et chacune doit passer une liste
blanche stricte vérifiée par le contrat. Le système n'écrit jamais dans le dépôt
analysé.

Les **contraintes du projet ne sont pas résolues** : aucun résolveur n'est lancé, donc
`constraints_verified` vaut `None` et chaque élément demande une validation humaine. Une
mise à jour majeure l'exige également.

## 7. Portée de l'évaluation

- **3 projets** dans le corpus, construits pour l'exercice, et non 6 à 8 projets réels
  annotés comme le protocole d'origine le prévoyait.
- **Pas de vérité terrain indépendante** : la comparaison porte sur deux lectures du
  même scan (présence contre atteignabilité), pas sur une référence externe. On ne peut
  donc pas calculer une précision ni un rappel au sens strict.
- **Aucune comparaison avec Grype** n'a été exécutée.
- Le chiffre de « réduction » mesure un **changement de priorisation**, pas une
  élimination de faux positifs. Les alertes dépriorisées restent dans le rapport.

## 8. Ce qui est conçu mais non implémenté

Les cinq prompts d'agents existent et sont testés contre les schémas, mais **aucun LLM
n'est appelé** : le pipeline tourne entièrement en mode déterministe. Le dashboard
Streamlit, le rapport PDF, le stockage SQLite et le processus worker sont conçus
(`docs/step8`, `step9`, `step10`) et non implémentés.

L'état exact de chaque fonctionnalité, avec sa preuve, est dans
[`FEATURES.md`](../FEATURES.md).
