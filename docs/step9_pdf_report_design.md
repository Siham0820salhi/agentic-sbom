# Étape 9 — Rapports PDF et HTML

**Statut : implémenté.** AgenticSBOM permet de produire des rapports PDF et HTML à partir des résultats d'analyse. Cette étape décrit le fonctionnement actuel, les modalités de génération et les limites à prendre en compte.

## 1. Objectif

Le rapport permet de conserver et de consulter les résultats d'une analyse de dépendances dans un format lisible et partageable.

Il complète les autres artefacts produits par le pipeline :

- le fichier `scan.json`, qui contient les résultats structurés de l'analyse ;
- le SBOM au format CycloneDX, lorsqu'il est disponible ;
- le rapport HTML ;
- le rapport PDF.

Le rapport présente les informations issues du scan. Il ne remplace ni les données structurées ni les preuves techniques associées.

## 2. Place dans l'architecture

La génération des rapports intervient dans la partie reporting du projet, après la collecte et le traitement des informations par les agents.

Le pipeline comprend cinq agents :

| Agent | Responsabilité |
|---|---|
| A1 | Construction et analyse de l'inventaire des dépendances (SBOM). |
| A2 | Recherche et enrichissement des vulnérabilités à partir des sources configurées. |
| A3 | Analyse statique de l'utilisation des dépendances. |
| A4 | Évaluation des risques et préparation des recommandations de remédiation. |
| A5 | Préparation des résultats finaux et génération des rapports. |

Le reporting exploite les résultats disponibles à la fin de l'analyse. Il ne doit pas être confondu avec le stockage des checkpoints du workflow ou avec le fichier JSON d'export.

## 3. Formats de sortie

### Rapport PDF

Le PDF fournit une présentation destinée à la consultation et au partage.

La génération s'appuie sur ReportLab, utilisé dans l'environnement du projet.

### Rapport HTML

Le rapport HTML fournit une version consultable dans un navigateur.

Les deux formats sont produits à partir des résultats de l'analyse. Leur disponibilité dépend de la bonne exécution de la génération et de la présence des données nécessaires.

### Fichiers complémentaires

Le rapport ne remplace pas les fichiers techniques :

- `scan.json` reste la référence pour les résultats structurés du scan ;
- le SBOM CycloneDX conserve la représentation de l'inventaire lorsque cet artefact a été généré ;
- les résultats des outils complémentaires, lorsqu'ils sont activés, restent des données distinctes.

## 4. Génération et régénération

Le pipeline peut générer les rapports à la fin d'un scan.

Il est également possible de régénérer les rapports à partir d'un fichier JSON d'analyse existant, sans exécuter une nouvelle analyse.

Commande :

```powershell
agenticsbom report --scan-json <chemin-vers-scan.json>
```

Exemple :

```powershell
agenticsbom report --scan-json .\output\<scan-id>\scan.json
```

Le chemin exact du fichier dépend du répertoire de sortie et de l'identifiant du scan.

**Important :** cette commande régénère les rapports à partir des données existantes. Elle ne relance pas les agents, ne recherche pas de nouvelles vulnérabilités et ne reconstruit pas automatiquement un nouveau SBOM.

## 5. Fidélité des informations

Les informations du rapport doivent rester cohérentes avec les résultats du scan.

Quelques principes importants :

- Les nombres de composants et de vulnérabilités proviennent des résultats de l'analyse.
- Une information absente ne doit pas être présentée comme une valeur nulle ou comme une preuve d'absence.
- Une source indisponible doit être distinguée d'une source ayant répondu sans résultat.
- Les limites de couverture doivent être prises en compte dans l'interprétation des résultats.
- Une recommandation ne constitue pas une preuve qu'une vulnérabilité est exploitable.

Le projet fonctionne en mode déterministe et ne nécessite pas de LLM pour exécuter son pipeline actuel. Les rapports ne doivent donc pas être présentés comme dépendant d'une génération narrative par LLM.

## 6. Interprétation des résultats de sécurité

### Résultats de l'analyse d'utilisation

L'analyse d'atteignabilité actuelle est réalisée au niveau du paquet. Elle ne démontre pas une atteignabilité réelle au niveau fonction dans le code de l'application.

Les statuts utilisés doivent être interprétés avec prudence :

| Statut | Interprétation |
|---|---|
| `POTENTIALLY_USED` | Le paquet présente des indices d'utilisation potentielle. |
| `NOT_DEMONSTRATED` | Aucun chemin d'utilisation n'a été démontré par l'analyse. Cela ne prouve pas l'absence de risque. |
| `UNKNOWN` | Les informations disponibles ne permettent pas de conclure. |

Le statut `REACHABLE` n'est pas actuellement produit par l'analyse.

### Couverture des vulnérabilités

Les résultats dépendent des sources disponibles et des informations fournies par le SBOM.

Une analyse partielle ne permet pas de conclure qu'un projet ne présente aucune vulnérabilité.

Il faut distinguer :

- l'absence de vulnérabilité retournée par les sources effectivement interrogées ;
- l'indisponibilité d'une source ;
- l'incomplétude de l'inventaire ;
- l'absence de données permettant de prendre une décision.

### Priorisation et remédiation

Les priorités et recommandations constituent une aide à la décision. Elles doivent être interprétées avec les informations et les limites associées au scan.

Une priorité élevée ne constitue pas, à elle seule, une preuve d'exploitation possible. De même, une mise à jour proposée doit être validée en tenant compte des contraintes du projet analysé.

## 7. Outils et dépendances

Le reporting PDF s'appuie sur ReportLab.

L'environnement de développement validé du projet utilise notamment :

- Python 3.11.9 ;
- ReportLab 4.4.4.

Les autres bibliothèques et outils du projet sont documentés dans `INSTALL.md`.

Les versions indiquées correspondent à l'environnement de validation documenté et ne doivent pas être interprétées comme une garantie de compatibilité avec toutes les versions futures.

## 8. Vérification

Avant une démonstration, il est recommandé de vérifier :

1. qu'un scan a été exécuté correctement ;
2. que le fichier `scan.json` correspondant existe ;
3. que les rapports PDF et HTML attendus ont été générés ;
4. que les fichiers peuvent être ouverts ;
5. que les informations affichées correspondent aux résultats du JSON ;
6. que les éventuelles limites de couverture sont correctement prises en compte.

Pour vérifier la commande disponible :

```powershell
agenticsbom report --help
```

Pour exécuter les tests du projet :

```powershell
.\scripts\run_tests.ps1
```

## 9. Limites et améliorations possibles

La présence d'une génération PDF et HTML ne signifie pas que toutes les fonctionnalités avancées envisagées dans les premières spécifications sont disponibles.

Les améliorations possibles comprennent notamment :

- une harmonisation plus poussée de la présentation entre le dashboard et les rapports ;
- une amélioration de la lisibilité des tableaux volumineux ;
- une présentation plus détaillée des preuves et des limites de l'analyse ;
- une vérification renforcée du traitement des textes non fiables dans le rendu ;
- des tests supplémentaires de reproductibilité et de compatibilité avec différents lecteurs PDF ;
- des améliorations de l'accessibilité des documents ;
- une meilleure traçabilité entre les informations affichées et les données sources.

Ces éléments doivent être considérés comme des pistes d'amélioration tant que leur implémentation et leurs tests ne sont pas confirmés.

## 10. Documents associés

- `README.md` : présentation générale et démarrage du projet.
- `INSTALL.md` : installation, configuration et commandes.
- `FEATURES.md` : fonctionnalités et limites connues.
- `PIPELINE.md` : déroulement du pipeline et responsabilités des agents.
- `AUDIT.md` : éléments d'audit et de validation.
- `docs/architecture.md` : architecture générale.
- `docs/step7_langgraph_workflow.md` : orchestration LangGraph.
- `docs/step8_dashboard_design.md` : dashboard Streamlit.
- `docs/step10_project_structure.md` : structure du code.

---

**À retenir :** le reporting PDF et HTML fait partie de l'implémentation actuelle d'AgenticSBOM. Le rapport restitue les résultats disponibles dans le scan ; il ne remplace pas les données structurées et ne supprime pas les limites de l'analyse.