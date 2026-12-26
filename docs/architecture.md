# Architecture

Ce document présente l'architecture générale d'AgenticSBOM et les principaux mécanismes actuellement utilisés par le projet.

Il distingue les fonctionnalités implémentées des orientations de conception qui ne sont pas encore réalisées.

## 1. Vue d'ensemble

AgenticSBOM est une plateforme d'analyse de la chaîne d'approvisionnement logicielle. Elle utilise cinq agents spécialisés, orchestrés par un graphe **LangGraph**.

Le pipeline suit les grandes étapes suivantes :

1. **A1 – Inventaire :** collecte les dépendances et construit le SBOM.
2. **A2 – Vulnérabilités :** recherche les vulnérabilités connues et examine les versions concernées.
3. **A3 – Atteignabilité :** analyse statiquement les indices d'utilisation des dépendances.
4. **A4 – Remédiation :** prépare des propositions de correction et leur priorisation.
5. **A5 – Rapport :** rassemble les résultats et prépare les exports.

Le fonctionnement standard est déterministe. Aucun appel à un modèle de langage n'est nécessaire pour exécuter le pipeline.

Les fichiers de prompts présents dans le projet ne signifient pas que les agents utilisent actuellement un LLM.

## 2. Principes de conception

### Code déterministe

Les opérations principales sont réalisées par du code :

- collecte des dépendances ;
- validation des données ;
- comparaison des versions ;
- interrogation des sources de vulnérabilités ;
- analyse statique ;
- calcul des priorités ;
- préparation des résultats et des rapports.

Les résultats ne dépendent donc pas d'une génération libre par un modèle de langage.

### Analyse statique et sécurité

Le code du projet analysé n'est pas exécuté ni importé par le scanner.

L'analyse des imports Python repose notamment sur l'AST. Cette approche permet d'examiner des indices d'utilisation sans lancer le programme analysé.

Les propositions de correction sont présentées à l'utilisateur. Elles ne sont pas appliquées automatiquement.

### Prudence dans l'interprétation

L'absence d'un indice d'utilisation ne prouve pas qu'une dépendance n'est jamais utilisée.

Les résultats de l'analyse doivent être interprétés en tenant compte du périmètre et des limites des mécanismes statiques.

## 3. Orchestration avec LangGraph

Les cinq agents sont organisés dans un workflow LangGraph.

Le graphe coordonne les différentes étapes, transmet les informations nécessaires et permet de gérer les résultats intermédiaires.

Les grandes étapes sont :

```text
START
  |
  v
A1 - Inventaire et SBOM
  |
  v
A2 - Recherche et rapprochement des vulnérabilités
  |
  v
A3 - Analyse statique de l'utilisation
  |
  v
A4 - Préparation des remédiations
  |
  v
A5 - Préparation et validation des résultats
  |
  v
Exports et statut final
  |
  v
END
```

Le déroulement peut être adapté en fonction des données disponibles et des options activées. Une analyse dont les données sont insuffisantes ne doit pas être présentée comme une analyse complète.

Les règles de routage et les mécanismes de gestion des erreurs sont définis dans les modules d'orchestration.

## 4. État partagé et contrats de données

Les agents échangent des informations structurées au moyen d'un état partagé.

Les contrats Pydantic définissent les structures métier utilisées dans le pipeline. Ils permettent notamment de représenter :

- les dépendances ;
- les composants du SBOM ;
- les vulnérabilités ;
- les résultats d'analyse ;
- les propositions de remédiation ;
- les événements et les erreurs ;
- les informations nécessaires à la génération des rapports.

Cette structuration facilite la validation des données et limite les échanges de valeurs non contrôlées entre les étapes.

## 5. Les cinq agents

### A1 – Inventaire et construction du SBOM

Cet agent collecte les informations disponibles sur les dépendances du projet.

Il prend en charge les mécanismes d'inventaire implémentés pour les projets Python, notamment l'analyse des fichiers de dépendances et des imports.

Il peut gérer les résolutions conditionnelles de `uv.lock` :

- `selected` : sélection d'une résolution ;
- `all_variants` : conservation des différentes variantes détectées.

Le résultat est un inventaire logiciel exportable au format CycloneDX 1.5.

### A2 – Recherche des vulnérabilités

Cet agent recherche les vulnérabilités associées aux dépendances identifiées.

Les sources utilisées sont :

- **OSV**, source principale ;
- **NVD**, source complémentaire activable.

Les versions sont examinées avec les règles de comparaison adaptées aux paquets Python, notamment PEP 440.

Les informations issues des sources sont rapprochées afin de construire des résultats exploitables par les étapes suivantes.

### A3 – Analyse de l'utilisation des dépendances

Cet agent examine les indices d'utilisation des paquets dans le code source.

L'analyse repose sur des mécanismes statiques, notamment l'analyse des imports Python.

Les résultats peuvent être classés dans les catégories suivantes :

- `POTENTIALLY_USED` ;
- `NOT_DEMONSTRATED` ;
- `UNKNOWN`.

**Limite importante :** cette analyse ne démontre pas l'atteignabilité d'une vulnérabilité au niveau fonction. Le statut `REACHABLE` n'est pas actuellement produit.

### A4 – Remédiation

Cet agent prépare des propositions de correction à partir des informations disponibles.

Les propositions peuvent être priorisées en fonction des éléments connus sur les vulnérabilités et les dépendances.

Les commandes ou modifications proposées ne sont pas exécutées automatiquement.

### A5 – Rapport

Cet agent rassemble les informations utiles à la restitution de l'analyse.

Le système prépare les résultats structurés et les exports disponibles, notamment les rapports HTML et PDF.

Le rapport doit conserver les limites et les incertitudes de l'analyse afin de ne pas présenter une hypothèse comme une certitude.

## 6. Outils et sources complémentaires

Certains outils externes peuvent compléter l'analyse principale.

| Outil | Rôle |
|---|---|
| OSV | Recherche des vulnérabilités. |
| NVD | Source complémentaire de vulnérabilités et informations CVE/CVSS. |
| Syft | Inventaire complémentaire pour comparaison. |
| Grype | Analyse externe utilisée pour comparer les résultats. |
| CycloneDX | Format de représentation du SBOM. |
| LangGraph | Orchestration des agents. |
| Pydantic | Validation des structures de données. |
| Streamlit | Interface du tableau de bord. |
| ReportLab | Génération des rapports PDF. |

Syft et Grype sont des outils complémentaires activables ; leur utilisation n'est pas à confondre avec le fonctionnement obligatoire de chaque analyse.

## 7. Entrées et sorties

### Entrées

Le scanner reçoit principalement :

- le chemin du projet à analyser ;
- les fichiers de dépendances disponibles ;
- les options de résolution ;
- les options relatives aux sources complémentaires ;
- les paramètres de configuration.

### Sorties

Les résultats sont enregistrés dans le répertoire de sortie associé à l'analyse.

Selon les fonctionnalités activées et les données disponibles, les artefacts peuvent comprendre :

| Fichier | Rôle |
|---|---|
| `scan.json` | Résultats structurés de l'analyse. |
| `sbom.cdx.json` | Export SBOM CycloneDX, lorsqu'il est généré. |
| `rapport.html` | Rapport consultable dans un navigateur. |
| `rapport.pdf` | Rapport PDF. |
| `grype-results.json` | Résultats de Grype lorsque cette intégration est activée et produit un résultat. |

La présence de tous ces fichiers n'est pas garantie pour chaque exécution : certains dépendent des options et du déroulement de l'analyse.

## 8. Interfaces et exécution

Le projet propose plusieurs moyens d'utiliser le pipeline :

- **CLI :** lancement d'une analyse depuis le terminal ;
- **Dashboard :** interface Streamlit pour consulter et lancer les analyses ;
- **Évaluation :** scripts permettant d'exécuter le scanner sur le corpus de projets.

Le dashboard utilise un mécanisme d'exécution séparé pour lancer les analyses. Les résultats peuvent ensuite être consultés à travers l'interface.

Une analyse déjà enregistrée peut également servir à régénérer les rapports sans relancer l'ensemble du pipeline.

## 9. Checkpoints et reprise

Le projet utilise un mécanisme de checkpointing SQLite associé à LangGraph.

Les checkpoints permettent de conserver l'état d'exécution nécessaire au mécanisme de reprise du workflow.

Ce mécanisme doit être distingué des exports de résultats : le fichier `scan.json` constitue une sortie d'analyse, tandis que le checkpointing concerne l'état d'exécution du graphe.

## 10. Limites architecturales

L'architecture actuelle présente plusieurs limites :

- le fonctionnement normal ne repose pas sur des agents LLM autonomes ;
- l'analyse d'utilisation est statique et ne prouve pas l'atteignabilité au niveau fonction ;
- les écosystèmes autres que ceux pris en charge ne doivent pas être considérés comme entièrement supportés ;
- les propositions de remédiation ne sont pas appliquées automatiquement ;
- les sources complémentaires dépendent de leur activation et de leur disponibilité ;
- une analyse partielle ou incertaine doit conserver explicitement ses limites.

Les détails sont présentés dans [docs/limitations.md](limitations.md).

## 11. Documents associés

- [FEATURES.md](../FEATURES.md) : état et maturité des fonctionnalités.
- [PIPELINE.md](../PIPELINE.md) : description du pipeline et du rôle des agents.
- [docs/limitations.md](limitations.md) : limites connues.
- [docs/threat_model.md](threat_model.md) : modèle de menace.
- [docs/step7_langgraph_workflow.md](step7_langgraph_workflow.md) : conception du workflow.
- [docs/step10_project_structure.md](step10_project_structure.md) : structure du projet.

---

**Cette architecture décrit le fonctionnement général actuellement retenu. Les éléments de conception non réalisés ne sont pas présentés comme des fonctionnalités disponibles.**