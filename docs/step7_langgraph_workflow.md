# Étape 7 — Workflow d'orchestration avec LangGraph

## 1. Objectif

Cette étape présente le workflow d'orchestration d'AgenticSBOM, construit avec **LangGraph**.

L'objectif est de coordonner les différentes phases d'une analyse de dépendances logicielles et de vulnérabilités, depuis l'inventaire du projet jusqu'à la génération du rapport final.

Le workflow repose sur cinq agents spécialisés :

- **A1 — SBOM** : inventaire des dépendances et construction du SBOM.
- **A2 — Vulnerability Analysis** : recherche et consolidation des vulnérabilités.
- **A3 — Reachability Analysis** : analyse statique de l'utilisation potentielle des dépendances.
- **A4 — Remediation** : évaluation des possibilités de correction et des risques associés.
- **A5 — Reporting** : préparation des résultats et génération des rapports.

L'orchestration permet de structurer les traitements, de transmettre les résultats entre les agents et de gérer les situations dans lesquelles les informations disponibles sont incomplètes.

## 2. Principes de fonctionnement

Le workflow suit plusieurs principes :

1. **Orchestration centralisée** : les différentes étapes sont coordonnées par LangGraph.
2. **Agents spécialisés** : chaque agent possède une responsabilité précise dans le processus d'analyse.
3. **Traitement déterministe** : le fonctionnement principal ne dépend pas d'un appel à un LLM.
4. **Traçabilité** : les résultats et les informations nécessaires au suivi de l'analyse sont conservés.
5. **Gestion des résultats incomplets** : une source indisponible ou une information manquante ne doit pas être interprétée comme une absence de vulnérabilité.
6. **Séparation des responsabilités** : l'inventaire, l'enrichissement, l'analyse de reachability, la remédiation et le reporting sont traités séparément.
7. **Sécurité de l'analyse** : le projet analysé n'est pas exécuté pour déterminer l'utilisation de ses dépendances.

## 3. Vue générale du workflow

Le traitement suit le parcours général suivant :

```mermaid
flowchart TD
    START([Début de l'analyse])
    A1["A1 — SBOM<br/>Inventaire des dépendances"]
    A2["A2 — Vulnerability Analysis<br/>OSV et sources complémentaires"]
    A3["A3 — Reachability Analysis<br/>Analyse statique"]
    A4["A4 — Remediation<br/>Évaluation des corrections"]
    A5["A5 — Reporting<br/>Synthèse et génération des rapports"]
    END([Fin de l'analyse])

    START --> A1
    A1 --> A2
    A2 --> A3
    A3 --> A4
    A4 --> A5
    A5 --> END
```

Ce schéma représente les grandes responsabilités fonctionnelles. Les conditions de routage, les traitements facultatifs et la gestion des erreurs sont pris en charge par l'orchestration.

## 4. Responsabilités des agents

### 4.1. A1 — Construction du SBOM

A1 identifie les dépendances du projet analysé et construit son inventaire logiciel.

Ses responsabilités comprennent notamment :

- L'identification des fichiers de dépendances pris en charge.
- L'extraction des dépendances directes et transitives.
- La résolution des versions lorsque les informations disponibles le permettent.
- La prise en compte des lockfiles et des informations de résolution.
- La production d'un SBOM au format CycloneDX 1.5.
- L'évaluation de la qualité et de la couverture de l'inventaire.

Le résultat de cette étape constitue l'entrée principale de l'analyse des vulnérabilités.

### 4.2. A2 — Recherche et consolidation des vulnérabilités

A2 recherche les vulnérabilités associées aux composants identifiés dans le SBOM.

Les principales responsabilités sont :

- L'interrogation d'OSV comme source principale.
- L'utilisation facultative de NVD.
- La normalisation des résultats provenant des sources.
- La consolidation et la déduplication des informations.
- La prise en compte des versions et des informations manquantes.
- Le suivi de la disponibilité des sources.

Les intégrations facultatives permettent également de compléter ou de comparer les résultats selon la configuration de l'analyse.

Une source indisponible ne signifie pas qu'un composant ne présente aucune vulnérabilité. La couverture de l'analyse doit tenir compte de ces indisponibilités.

### 4.3. A3 — Analyse de reachability

A3 cherche à déterminer si l'utilisation d'un composant potentiellement vulnérable est démontrée par les éléments statiques disponibles dans le projet.

L'analyse repose notamment sur :

- Les dépendances et les relations entre composants.
- Les informations d'importation disponibles.
- Les indices d'utilisation identifiables dans le code source.
- Les limites de l'analyse statique.

L'analyse actuelle est principalement **au niveau du package**. Elle ne démontre pas systématiquement qu'une fonction vulnérable est effectivement appelée pendant l'exécution.

Les statuts utilisés doivent donc être interprétés avec prudence :

| Statut | Signification |
|---|---|
| `POTENTIALLY_USED` | Des indices suggèrent une utilisation potentielle du composant. |
| `NOT_DEMONSTRATED` | L'utilisation n'a pas été démontrée par l'analyse effectuée. |
| `UNKNOWN` | Les informations disponibles ne permettent pas de conclure. |

Le statut `REACHABLE` n'est pas produit par l'analyse actuelle.

En particulier, `NOT_DEMONSTRATED` ne signifie pas que le composant est définitivement inutilisé ou qu'il ne présente aucun risque.

### 4.4. A4 — Évaluation de la remédiation

A4 exploite les informations issues des étapes précédentes pour évaluer les possibilités de correction.

Ses responsabilités comprennent :

- L'identification des dépendances concernées.
- L'évaluation des possibilités de mise à jour.
- La prise en compte des informations de vulnérabilité.
- L'analyse des risques et des contraintes de compatibilité disponibles.
- La préparation de recommandations de remédiation.

Une recommandation ne constitue pas une garantie que la mise à jour est compatible avec toutes les fonctionnalités du projet.

La décision finale doit tenir compte du contexte technique et des validations nécessaires.

### 4.5. A5 — Génération des rapports

A5 rassemble les résultats produits par les agents et prépare leur restitution.

Cette étape comprend :

- La synthèse des informations du SBOM.
- La présentation des vulnérabilités détectées.
- La restitution des résultats de reachability.
- La présentation des recommandations de remédiation.
- La prise en compte des limites et des informations manquantes.
- La génération des rapports HTML et PDF.

Les rapports doivent distinguer les résultats confirmés, les résultats potentiels et les informations inconnues.

## 5. Gestion des résolutions de dépendances

Le workflow prend en compte deux modes de résolution.

| Mode | Fonctionnement |
|---|---|
| `selected` | Utilise la résolution sélectionnée pour l'analyse. |
| `all_variants` | Préserve les différentes variantes de résolution présentes dans le lockfile UV. |

Le mode `selected` constitue le mode par défaut.

Le mode `all_variants` permet de conserver plusieurs variantes dépendant des marqueurs d'environnement, plutôt que de sélectionner arbitrairement une seule version.

Ce mode ne peut pas être combiné avec l'option `--python-version`, car les deux paramètres correspondent à des stratégies de résolution différentes.

Lorsque plusieurs variantes sont conservées, la qualité et la portée du SBOM doivent être interprétées en tenant compte de cette multiplicité.

## 6. Gestion des erreurs et de la couverture

Le workflow doit distinguer les erreurs techniques, les indisponibilités de sources et les limites intrinsèques de l'analyse.

Quelques exemples :

| Situation | Conséquence |
|---|---|
| Source de vulnérabilités indisponible | Couverture potentiellement incomplète. |
| Informations de version manquantes | Correspondance de vulnérabilité incertaine. |
| SBOM partiel | Inventaire incomplet des dépendances. |
| Analyse statique insuffisante | Résultat de reachability potentiellement `UNKNOWN`. |
| Informations de remédiation insuffisantes | Recommandation limitée ou incertaine. |

Les raisons d'une couverture incomplète doivent être conservées et présentées dans les résultats lorsque cela est pertinent.

Un résultat sans vulnérabilité détectée ne constitue pas une preuve que le projet est sécurisé.

## 7. Parallélisme et intégrations externes

Certaines opérations peuvent faire intervenir plusieurs sources ou traitements indépendants.

Le parallélisme permet notamment d'organiser les recherches et les enrichissements lorsque leur exécution indépendante est possible.

Les intégrations externes comprennent notamment :

| Outil ou source | Rôle |
|---|---|
| OSV | Recherche principale de vulnérabilités. |
| NVD | Source complémentaire facultative. |
| Syft | Inventaire logiciel complémentaire et comparaison du SBOM. |
| Grype | Analyse externe des vulnérabilités et comparaison des résultats. |

Syft et Grype sont des intégrations complémentaires et facultatives. Ils ne remplacent pas les responsabilités des agents A1 et A2.

La disponibilité de ces outils dépend de leur configuration et de leur présence dans l'environnement d'exécution.

## 8. Persistance et traçabilité

L'application utilise une persistance SQLite pour les informations de suivi et les mécanismes de checkpointing de l'orchestration.

Il faut distinguer :

- **Les résultats d'analyse** : informations produites pendant le scan et artefacts exportés.
- **Les checkpoints** : informations utilisées par l'orchestration pour conserver son état.
- **La base applicative** : données persistées par les composants de stockage.

Ces éléments ont des responsabilités différentes et ne doivent pas être confondus.

Les fichiers de sortie et les données de suivi sont gérés dans les emplacements prévus par la configuration de l'application.

## 9. Sécurité de l'orchestration

Le workflow applique plusieurs précautions :

- Le dépôt analysé est traité comme une entrée non fiable.
- Le code du projet analysé n'est pas exécuté pour déterminer la reachability.
- Les opérations d'analyse et les sorties sont séparées du dépôt cible.
- Les intégrations externes sont facultatives et dépendent de la configuration.
- Les erreurs et les indisponibilités doivent être distinguées des résultats négatifs.
- Les recommandations produites ne doivent pas être considérées comme des modifications automatiquement appliquées au dépôt.

L'objectif est d'évaluer les risques sans transformer le processus d'analyse en exécution du projet cible.

## 10. Tests et validation

La validation du workflow doit couvrir les différentes étapes et leurs interactions.

Les catégories de tests importantes sont :

1. **Tests des agents** : vérifier les responsabilités et les résultats de chaque agent.
2. **Tests de l'orchestration** : vérifier le passage des données entre les étapes.
3. **Tests de routage** : vérifier les chemins conditionnels et les arrêts anticipés.
4. **Tests des erreurs** : vérifier le comportement face aux sources indisponibles et aux résultats incomplets.
5. **Tests de résolution** : vérifier les modes `selected` et `all_variants`.
6. **Tests de persistance** : vérifier les données de suivi et les checkpoints.
7. **Tests de bout en bout** : exécuter le workflow sur des projets de test représentatifs.
8. **Tests de sécurité** : vérifier que l'analyse ne provoque pas l'exécution du code du projet cible.

Les résultats de validation doivent être consultés dans la suite de tests et les rapports d'évaluation correspondants, plutôt que reproduits ici sous forme de compteurs susceptibles de devenir obsolètes.

## 11. Limites actuelles

Le workflow présente plusieurs limites qu'il est important de communiquer :

- La reachability reste principalement une analyse statique au niveau du package.
- L'absence de preuve d'utilisation ne prouve pas l'absence d'utilisation réelle.
- Les appels dynamiques, la réflexion et certains mécanismes d'exécution peuvent échapper à l'analyse statique.
- La qualité des résultats dépend des informations fournies par les sources externes.
- Les versions inconnues ou les variantes de résolution peuvent limiter la précision des correspondances.
- Une recommandation de remédiation nécessite une validation dans le contexte réel du projet.

Ces limites doivent être prises en compte lors de l'interprétation des rapports.

## 12. Documents associés

- [README.md](../README.md) : présentation générale et démarrage du projet.
- [FEATURES.md](../FEATURES.md) : fonctionnalités et niveau de maturité.
- [PIPELINE.md](../PIPELINE.md) : description détaillée du pipeline.
- [docs/architecture.md](architecture.md) : architecture logicielle.
- [docs/threat_model.md](threat_model.md) : sécurité et modèle de menace.
- [docs/step8_dashboard_design.md](step8_dashboard_design.md) : conception et fonctionnement du dashboard.
- [docs/step9_pdf_report_design.md](step9_pdf_report_design.md) : génération et présentation des rapports.
- [docs/step10_project_structure.md](step10_project_structure.md) : structure du projet.