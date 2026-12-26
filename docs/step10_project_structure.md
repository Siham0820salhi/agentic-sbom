# Étape 10 — Structure du projet et architecture du code

**Statut : document de conception actualisé à partir de l'architecture actuelle d'AgenticSBOM.**

Ce document présente l'organisation générale du code, les responsabilités des principales couches et les choix d'architecture du projet.

Il ne constitue pas une liste de fonctionnalités futures à considérer comme déjà disponibles. Pour connaître l'état précis des fonctionnalités, consulter `FEATURES.md`.

## 1. Objectifs de l'architecture

AgenticSBOM est organisé autour de cinq agents spécialisés, orchestrés par LangGraph :

- **A1 – SBOM :** inventaire des dépendances et construction du SBOM.
- **A2 – Sources :** recherche et rapprochement des vulnérabilités.
- **A3 – Analyse :** examen statique des indices d'utilisation des dépendances.
- **A4 – Remédiation :** préparation et priorisation des propositions de correction.
- **A5 – Rapport :** préparation des résultats et des exports.

L'architecture vise principalement à :

1. Séparer les contrats métier, les traitements et les outils externes.
2. Encadrer les interactions avec le réseau et les processus externes.
3. Valider les données échangées entre les agents.
4. Conserver un fonctionnement déterministe sans dépendre d'un LLM.
5. Faciliter les tests unitaires et les tests d'intégration.
6. Conserver les incertitudes et les limites dans les résultats.

## 2. Organisation générale

Le code applicatif est organisé dans `src/agenticsbom/`.

Les principaux domaines fonctionnels sont les suivants :

| Domaine | Responsabilité |
|---|---|
| `schemas` | Contrats métier et structures de données. |
| `config` | Configuration et paramètres de fonctionnement. |
| `security` | Contrôles de sécurité, chemins et données non fiables. |
| `services` | Traitements métier déterministes et fonctions de validation. |
| `tools` | Adaptateurs vers les sources externes et outils techniques. |
| `agents` | Implémentation des étapes A1 à A5. |
| `orchestration` | Graphe LangGraph, état partagé et routage. |
| `storage` | Persistance et gestion des données d'exécution. |
| `worker` | Exécution des analyses en processus séparé. |
| `reporting` | Préparation et génération des rapports. |
| `dashboard` | Interface Streamlit. |
| `cli` | Interface en ligne de commande. |

Cette organisation représente les responsabilités fonctionnelles. Elle ne signifie pas que chaque responsabilité correspond à un module autonome ou à un sous-paquet indépendant.

## 3. Séparation des responsabilités

### Contrats et validation

Les contrats structurent les informations échangées entre les différentes étapes.

Pydantic est utilisé pour valider les données métier et limiter les échanges de structures non contrôlées.

Les résultats des agents doivent conserver des informations suffisamment structurées pour être exploités par les étapes suivantes et par les exports.

### Services métier

Les services regroupent les traitements déterministes qui ne doivent pas dépendre directement de l'interface utilisateur.

Ils interviennent notamment dans la validation des données, la comparaison des versions et les règles métier.

### Outils externes

Les outils encapsulent les interactions avec les sources et les exécutables externes.

Les intégrations principales comprennent :

- OSV ;
- NVD ;
- Syft ;
- Grype.

L'utilisation de Syft et de Grype est complémentaire et dépend des options activées.

### Agents

Les agents exécutent les étapes fonctionnelles du pipeline.

Ils utilisent les contrats et les outils disponibles pour produire des résultats structurés.

Le fonctionnement livré est déterministe : les fichiers de prompts présents dans `src/agenticsbom/prompts/` ne sont pas exécutés comme des appels à un modèle de langage.

### Orchestration

Le dossier `orchestration` regroupe les mécanismes nécessaires à l'exécution du workflow :

- état partagé ;
- graphe LangGraph ;
- routage ;
- gestion des erreurs ;
- sérialisation des checkpoints.

LangGraph organise l'enchaînement des étapes et la transmission des résultats.

### Stockage et exécution

Le stockage intervient dans la conservation des données nécessaires au fonctionnement de l'application et au checkpointing.

Le worker permet d'exécuter une analyse dans un processus séparé du dashboard.

Les fichiers d'export d'une analyse et les données de checkpointing ont des rôles distincts : les premiers représentent les résultats produits, tandis que les seconds concernent l'état d'exécution du workflow.

### Présentation et rapports

Le dashboard Streamlit permet de lancer et de consulter des analyses.

Le système de reporting prépare les rapports HTML et PDF ainsi que les autres exports disponibles.

La génération des rapports peut également être relancée à partir d'un fichier `scan.json` existant, sans refaire l'analyse initiale.

## 4. Sécurité et maîtrise des effets de bord

L'architecture prend en compte plusieurs catégories de risques.

| Risque | Principe de protection |
|---|---|
| Exécution du projet analysé | Le code du projet cible n'est pas exécuté ni importé par le scanner. |
| Entrées non fiables | Les données externes sont traitées comme des données à valider. |
| Secrets | Les informations sensibles ne doivent pas être exposées dans les journaux ou les résultats. |
| Commandes externes | Les outils externes sont appelés par des mécanismes contrôlés. |
| Chemins de fichiers | Les chemins analysés sont soumis aux contrôles de sécurité prévus par le projet. |
| Résultats incertains | Les statuts et les limites doivent être conservés au lieu de produire une conclusion injustifiée. |

L'analyse Python repose notamment sur l'AST. Elle permet d'examiner les imports sans exécuter le code du projet analysé.

Les propositions de remédiation ne sont pas exécutées automatiquement.

Les protections doivent être interprétées dans le périmètre effectivement couvert par les tests. Elles ne constituent pas une garantie absolue contre toutes les attaques.

## 5. Gestion de la configuration

La configuration permet de contrôler les paramètres de fonctionnement sans modifier le code.

Le projet utilise notamment des variables d'environnement pour les paramètres relatifs :

- aux chemins autorisés ;
- au répertoire de sortie ;
- au cache ;
- au fonctionnement hors ligne ;
- aux sources complémentaires ;
- aux options relatives aux modèles de langage.

Le fichier `.env.example` documente les variables configurables.

Le fonctionnement déterministe normal ne nécessite aucune clé d'API LLM.

Les valeurs sensibles ne doivent pas être intégrées dans les exports ou les journaux.

## 6. Gestion des dépendances et des versions

La résolution des dépendances Python doit tenir compte des contraintes de version et des marqueurs d'environnement.

AgenticSBOM prend notamment en charge deux modes de résolution :

| Mode | Description |
|---|---|
| `selected` | Utilise une résolution sélectionnée pour l'analyse. |
| `all_variants` | Conserve les variantes de résolution présentes dans le fichier de verrouillage pris en charge. |

Le mode `all_variants` permet de préserver les variantes conditionnelles au lieu de choisir arbitrairement une version.

Il ne doit pas être combiné avec l'option `--python-version`.

L'analyse des dépendances ne doit pas être confondue avec une installation automatique du projet cible.

## 7. État partagé et checkpointing

Les agents utilisent un état partagé pour transmettre les informations nécessaires au déroulement du pipeline.

Cet état contient des données structurées relatives à l'analyse, notamment les composants, les vulnérabilités, les résultats d'analyse et les propositions de remédiation.

Le checkpointing LangGraph permet de conserver l'état nécessaire à l'exécution du workflow.

La sérialisation doit préserver les types métier utilisés par les agents. Les mécanismes de sérialisation et leur configuration sont gérés dans la couche d'orchestration.

Les détails techniques précis de chaque réducteur ou de chaque nœud doivent être consultés dans le code d'orchestration et dans `PIPELINE.md`.

## 8. Tests et qualité

Le projet dispose d'une suite de tests couvrant différentes parties de l'application.

Les tests ont notamment pour rôle de vérifier :

- la validation des contrats ;
- les traitements métier ;
- les règles de comparaison des versions ;
- le comportement des agents ;
- le routage du workflow ;
- la gestion des erreurs ;
- les mécanismes de sécurité ;
- les intégrations et les exports.

Les tests utilisant des services externes doivent être distingués des tests exécutables sans réseau.

Pour lancer la suite :

```powershell
.\scripts\run_tests.ps1
```

Pour examiner les tests marqués `live` :

```powershell
.\scripts\run_tests.ps1 -Live
```

Le nombre de tests et leur résultat doivent être relevés à partir de l'exécution actuelle, et non repris d'une ancienne version de ce document.

## 9. Évaluation et reproductibilité

Le projet possède un corpus de projets de test dans `evaluation/corpus`.

L'évaluation permet d'exécuter le pipeline sur plusieurs projets et d'examiner les résultats obtenus.

Les résultats doivent être interprétés selon :

- les dépendances effectivement détectées ;
- les vulnérabilités retournées par les sources ;
- les résultats d'analyse statique ;
- les limites de couverture ;
- les statuts finaux des analyses.

Une comparaison avec Grype constitue une comparaison entre outils, et non une vérité terrain indépendante.

Les résultats expérimentaux ne doivent pas être présentés comme une preuve générale de précision ou de rappel sans référence à une vérité terrain indépendante.

## 10. Éléments de conception non disponibles

Les anciennes versions de ce document décrivaient plusieurs éléments qui ne doivent plus être considérés comme des fonctionnalités actuelles :

- une résolution générale des dépendances dans un environnement isolé ;
- la prise en charge complète de npm, Debian et Docker ;
- une analyse d'atteignabilité au niveau fonction ;
- des agents autonomes pilotés par un LLM ;
- une exécution automatique des remédiations ;
- une garantie complète de sécurité pour toutes les entrées possibles.

Les éléments non disponibles ou partiellement disponibles doivent être vérifiés dans `FEATURES.md` et dans les tests correspondants.

## 11. Documents associés

| Document | Contenu |
|---|---|
| `README.md` | Présentation générale et utilisation du projet. |
| `FEATURES.md` | État et maturité des fonctionnalités. |
| `INSTALL.md` | Installation et configuration. |
| `PIPELINE.md` | Fonctionnement du workflow et rôle des agents. |
| `AUDIT.md` | Éléments relatifs à l'audit du projet. |
| `docs/architecture.md` | Synthèse de l'architecture actuelle. |
| `docs/threat_model.md` | Analyse des menaces et protections. |
| `docs/step7_langgraph_workflow.md` | Conception et fonctionnement du workflow. |
| `docs/step8_dashboard_design.md` | Conception du dashboard. |
| `docs/step9_pdf_report_design.md` | Conception des rapports. |

---

**Conclusion**

L'architecture d'AgenticSBOM sépare les responsabilités de l'inventaire, de la recherche des vulnérabilités, de l'analyse statique, de la remédiation et du reporting.

Les choix d'organisation visent à rendre le pipeline structuré, testable et traçable, tout en conservant une distinction claire entre les fonctionnalités réellement disponibles et les évolutions envisagées.