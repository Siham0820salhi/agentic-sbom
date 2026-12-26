# Étape 8 — Dashboard Streamlit

## 1. Présentation

AgenticSBOM dispose d'un dashboard développé avec **Streamlit**. Il permet de piloter les analyses de dépendances, de consulter les résultats produits par les agents et d'accéder aux principaux livrables.

Le dashboard constitue l'interface utilisateur du projet. Il s'appuie sur le pipeline d'orchestration existant et ne remplace pas les responsabilités des agents A1 à A5.

L'interface utilise un thème sombre et présente les informations de manière structurée afin de faciliter l'exploration des résultats.

Contrairement à la conception initiale, le dashboard n'est plus une fonctionnalité à développer : son implémentation fait partie du projet actuel.

## 2. Objectifs du dashboard

Le dashboard répond principalement aux besoins suivants :

- Lancer une analyse sur un projet.
- Configurer les paramètres disponibles pour le scan.
- Suivre le déroulement d'une analyse.
- Consulter les composants et les dépendances inventoriés.
- Explorer les vulnérabilités détectées.
- Examiner les résultats de l'analyse de reachability.
- Consulter les recommandations de remédiation.
- Accéder aux rapports et aux fichiers produits.
- Présenter les limites et les informations manquantes pour faciliter l'interprétation des résultats.

## 3. Architecture générale

Le dashboard s'intègre à l'architecture globale d'AgenticSBOM.

```mermaid
flowchart TD
    U([Utilisateur])
    UI["Dashboard Streamlit"]
    SCAN["Lancement et configuration du scan"]
    WORKER["Worker / exécution du pipeline"]
    GRAPH["Orchestration LangGraph"]
    A1["A1 — SBOM"]
    A2["A2 — Vulnérabilités"]
    A3["A3 — Reachability"]
    A4["A4 — Remédiation"]
    A5["A5 — Reporting"]
    STORE[("Persistance et checkpoints")]
    OUTPUT["Rapports et artefacts"]

    U --> UI
    UI --> SCAN
    SCAN --> WORKER
    WORKER --> GRAPH
    GRAPH --> A1 --> A2 --> A3 --> A4 --> A5
    GRAPH <--> STORE
    A5 --> OUTPUT
    OUTPUT --> UI
    STORE --> UI
```

Le principe général est de séparer l'interface, l'exécution des analyses et la persistance des résultats.

- **Dashboard** : fournit les interactions et la visualisation des résultats.
- **Worker** : prend en charge l'exécution du traitement en dehors du processus d'interface.
- **LangGraph** : coordonne les agents et les différentes étapes du pipeline.
- **Persistance** : conserve les informations nécessaires au suivi et à la reprise de l'orchestration.
- **Artefacts** : regroupent les résultats exportés par l'application.

Cette séparation permet de ne pas confondre les responsabilités de l'interface et celles du moteur d'analyse.

## 4. Pages et fonctionnalités

Le dashboard est organisé autour de sept pages. Elles couvrent les principales opérations de l'application.

Les pages permettent notamment de retrouver les fonctionnalités suivantes :

| Fonctionnalité | Description |
|---|---|
| Analyse d'un projet | Sélectionner un projet et lancer une analyse. |
| Inventaire SBOM | Consulter les composants et les dépendances détectés. |
| Vulnérabilités | Explorer les vulnérabilités associées aux composants. |
| Reachability | Examiner les résultats et les limites de l'analyse statique. |
| Remédiation | Consulter les possibilités de correction et les recommandations. |
| Reporting | Accéder aux rapports et aux résultats exportés. |
| Suivi de l'analyse | Consulter les informations relatives à l'exécution et aux résultats disponibles. |

Les intitulés exacts des pages peuvent évoluer avec l'organisation du dashboard. Cette documentation décrit leurs responsabilités fonctionnelles sans figer inutilement leur disposition graphique.

## 5. Lancement et suivi des analyses

L'utilisateur peut lancer une analyse depuis le dashboard.

Le traitement est pris en charge par le worker et utilise le pipeline d'orchestration existant.

Les paramètres de lancement correspondent aux options réellement prises en charge par le projet, notamment :

- Le chemin du projet à analyser.
- Le mode de résolution des dépendances : `selected` ou `all_variants`.
- La version Python lorsque le mode de résolution le permet.
- L'activation éventuelle de NVD.
- La limite des résultats NVD avec `--nvd-max`.
- L'activation facultative de Syft et Grype.
- Les autres options disponibles dans l'interface et le moteur de scan.

Le mode `all_variants` permet de préserver les différentes variantes de résolution présentes dans un lockfile UV. Il ne peut pas être combiné avec `--python-version`.

Le dashboard permet ensuite de consulter les informations et les résultats disponibles pour l'analyse.

## 6. Présentation des résultats

Les informations affichées proviennent des résultats produits par les agents.

### 6.1. Inventaire logiciel

La partie SBOM présente les composants identifiés, leurs versions et les informations de dépendance disponibles.

La qualité de l'inventaire doit également être prise en compte : un SBOM partiel ne représente pas nécessairement l'ensemble des dépendances du projet.

### 6.2. Vulnérabilités

Les vulnérabilités sont présentées avec les informations disponibles, notamment :

- Les identifiants des avis de sécurité.
- Les composants concernés.
- Les versions affectées lorsque les données le permettent.
- Les informations de sévérité.
- Les sources ayant fourni les résultats.
- Les éventuelles informations complémentaires.

Les résultats issus de plusieurs sources doivent être interprétés en tenant compte de leur provenance et des éventuelles informations manquantes.

### 6.3. Reachability

La page consacrée à la reachability présente les résultats de l'analyse statique.

Les statuts actuels sont :

| Statut | Interprétation |
|---|---|
| `POTENTIALLY_USED` | Des indices suggèrent une utilisation potentielle du composant. |
| `NOT_DEMONSTRATED` | L'analyse n'a pas démontré l'utilisation dans le périmètre examiné. |
| `UNKNOWN` | Les informations disponibles sont insuffisantes pour conclure. |

Le niveau d'analyse reste principalement celui du package.

Le statut `REACHABLE` n'est pas actuellement produit. Il ne faut donc pas présenter un résultat `NOT_DEMONSTRATED` comme une preuve d'absence de risque.

### 6.4. Remédiation

La partie remédiation présente les recommandations calculées par A4.

Elle permet de consulter les possibilités de mise à jour, les contraintes identifiées et les informations de priorité disponibles.

Les recommandations sont des propositions qui nécessitent une validation adaptée au contexte du projet. Elles ne signifient pas que les modifications ont été automatiquement appliquées au dépôt analysé.

### 6.5. Rapports et artefacts

Le dashboard donne accès aux livrables produits pendant l'analyse.

Selon les résultats et les fonctionnalités activées, les artefacts peuvent notamment comprendre :

- Le rapport PDF.
- Le rapport HTML.
- Le fichier JSON du scan.
- Le SBOM CycloneDX.
- Les résultats complémentaires de certains outils externes.

La disponibilité de chaque artefact dépend du déroulement du scan et des options utilisées.

## 7. Gestion des résultats incomplets

L'interface doit restituer les limites des analyses sans donner une impression injustifiée de sécurité.

Les situations importantes comprennent :

- Un inventaire SBOM partiel.
- Une source de vulnérabilités indisponible.
- Des versions de dépendances inconnues.
- Des résultats de reachability incertains.
- Une analyse interrompue ou terminée avec des limitations.
- Un artefact qui n'a pas pu être généré.

Il est important de distinguer l'absence de vulnérabilité détectée de l'absence de vulnérabilité réelle.

Un résultat incomplet doit être interprété en tenant compte de la couverture effectivement obtenue.

## 8. Sécurité et séparation des responsabilités

Le dashboard s'inscrit dans les règles de sécurité générales du projet.

Les principes importants sont :

- Le projet analysé est considéré comme une entrée non fiable.
- Son code n'est pas exécuté pour réaliser l'analyse statique de reachability.
- Les traitements d'analyse sont séparés de l'interface.
- Les résultats et les artefacts sont produits dans les emplacements prévus par l'application.
- Les erreurs et les limites de couverture doivent être restituées sans les masquer.
- Les recommandations de correction ne sont pas exécutées automatiquement sur le projet cible.

Les chemins de scan et les options d'exécution doivent respecter les contrôles de sécurité du moteur.

## 9. Tests et validation

Le dashboard doit être validé à travers des tests adaptés à ses responsabilités.

Les vérifications importantes comprennent :

1. Le chargement de l'application et l'accès aux pages.
2. Le lancement d'une analyse depuis l'interface.
3. La transmission correcte des paramètres au moteur.
4. La consultation des résultats d'un scan.
5. L'affichage des résultats partiels et des limitations.
6. L'accès aux rapports et aux artefacts disponibles.
7. La gestion des erreurs d'exécution.
8. La cohérence entre les résultats affichés et les données produites par le pipeline.

Les tests automatisés et les vérifications manuelles doivent être consultés pour établir le niveau réel de validation. Les comportements non vérifiés ne doivent pas être présentés comme garantis.

## 10. Limites et améliorations possibles

Le dashboard évolue avec les fonctionnalités du moteur AgenticSBOM.

Les améliorations possibles peuvent concerner :

- L'enrichissement des visualisations et des filtres.
- L'amélioration de la navigation entre les composants et les vulnérabilités.
- La comparaison de plusieurs scans.
- L'amélioration du suivi des analyses longues.
- L'enrichissement des informations de traçabilité.
- L'amélioration de l'expérience utilisateur lors de l'exploration des rapports.

Ces améliorations doivent être distinguées des fonctionnalités déjà implémentées.

## 11. Documents associés

- [README.md](../README.md) : présentation et installation du projet.
- [FEATURES.md](../FEATURES.md) : fonctionnalités et niveau de maturité.
- [INSTALL.md](../INSTALL.md) : installation et configuration.
- [PIPELINE.md](../PIPELINE.md) : déroulement du pipeline.
- [docs/architecture.md](architecture.md) : architecture logicielle.
- [docs/step7_langgraph_workflow.md](step7_langgraph_workflow.md) : workflow d'orchestration.
- [docs/step9_pdf_report_design.md](step9_pdf_report_design.md) : rapports et génération PDF.
- [docs/step10_project_structure.md](step10_project_structure.md) : structure du projet.