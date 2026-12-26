# Le pipeline de A à Z

Comment AgenticSBOM transforme un dossier de projet en inventaire logiciel, analyse de vulnérabilités, évaluation de l'utilisation des dépendances et rapports.

Ce document présente le fonctionnement du pipeline, ses étapes principales et les limites à prendre en compte lors de l'interprétation des résultats.

---

## 0. Vue d'ensemble

```text
Dossier du projet
       |
       v
A1 — Inventaire et génération du SBOM
       |
       v
A2 — Collecte et analyse des vulnérabilités
       |
       v
A3 — Évaluation de l'atteignabilité
       |
       v
A4 — Planification des remédiations
       |
       v
A5 — Validation et restitution
       |
       v
scan.json
sbom.cdx.json
rapport.html
rapport.pdf
```

Les étapes sont orchestrées par **LangGraph**. Les nœuds échangent des informations à travers un état partagé, plutôt que de s'appeler directement les uns les autres.

Cette organisation permet de structurer les dépendances entre les étapes, d'exécuter certaines tâches en parallèle et de gérer les erreurs selon leur nature.

Les outils complémentaires Syft et Grype peuvent également intervenir dans le pipeline lorsqu'ils sont activés.

---

## 1. Les points d'entrée

Plusieurs interfaces permettent de lancer une analyse.

| Entrée | Fonctionnement |
|---|---|
| CLI | `agenticsbom scan --path <dossier>` |
| Tableau de bord | L'utilisateur sélectionne un projet et configure son analyse. |
| Évaluation expérimentale | `evaluation/run_evaluation.py` exécute les analyses sur un corpus de projets. |

### 1.1. Interface en ligne de commande

La commande principale est :

```powershell
agenticsbom scan --path <chemin-du-projet>
```

Elle permet de préciser notamment :

- le répertoire à analyser ;
- l'identifiant du scan ;
- la version Python cible ;
- le mode de résolution des dépendances ;
- l'activation de NVD ;
- l'utilisation facultative de Syft et Grype.

La commande `agenticsbom scan --help` présente les options disponibles.

### 1.2. Tableau de bord

Le tableau de bord fournit une interface graphique pour configurer et suivre les analyses.

L'exécution du scan est déléguée à un processus de travail séparé. Cela évite de faire tourner toute l'analyse directement dans le processus principal de l'interface.

### 1.3. Évaluation expérimentale

Le script `evaluation/run_evaluation.py` permet d'exécuter des analyses sur le corpus prévu pour l'évaluation et de produire des résultats comparables.

Il faut distinguer cette évaluation des analyses CLI configurées individuellement : les sources et options effectivement activées peuvent être différentes.

---

## 2. L'état partagé et l'orchestration

Les étapes du pipeline utilisent un état commun défini dans :

```text
src/agenticsbom/orchestration/state.py
```

Cet état transporte les informations nécessaires à l'analyse : composants, vulnérabilités, résultats d'atteignabilité, remédiations, traces, erreurs et informations de couverture.

Le graphe et son câblage sont définis dans :

```text
src/agenticsbom/orchestration/graph.py
```

Les implémentations utilisées par le scan CLI sont notamment reliées à la classe `RealNodes` dans :

```text
src/agenticsbom/cli.py
```

Les fonctions de fusion de l'état évitent de traiter toutes les données comme de simples valeurs indépendantes. Certaines informations sont accumulées, d'autres sont fusionnées selon une clé ou une règle spécifique.

Cette organisation est importante pour les tâches parallèles et la reprise d'une exécution.

---

## 3. Agent 1 — Inventaire et génération du SBOM

**Objectif :** identifier les dépendances du projet et construire une représentation de son inventaire logiciel.

Cette étape examine les fichiers de configuration et de verrouillage disponibles.

Elle peut également analyser les imports Python à l'aide de l'arbre syntaxique (AST), sans importer ni exécuter le code du projet analysé.

### 3.1. Détection des fichiers

Les fichiers de dépendances sont détectés pour déterminer les informations disponibles.

Exemples :

- `uv.lock`
- `poetry.lock`
- `requirements.txt`
- `pyproject.toml`

La présence d'un fichier de verrouillage peut permettre de récupérer davantage d'informations sur les dépendances transitives.

### 3.2. Construction du SBOM

Le SBOM est construit à partir des informations de dépendances récupérées.

Il contient notamment :

- les noms et versions des composants ;
- leurs identifiants de paquet, notamment les PURL ;
- les relations entre dépendances lorsqu'elles sont disponibles ;
- les informations permettant de distinguer les dépendances directes et transitives ;
- des informations sur la qualité et la couverture de l'inventaire.

Le graphe de dépendances est essentiel pour les étapes suivantes.

**Limite importante :** un fichier `requirements.txt` ne fournit généralement pas à lui seul le graphe complet des relations transitives. L'absence d'une relation dans les données ne signifie donc pas nécessairement que cette relation n'existe pas.

### 3.3. Modes de résolution

Le projet propose deux modes :

| Mode | Fonctionnement |
|---|---|
| `selected` | Retient une résolution sélectionnée des dépendances. |
| `all_variants` | Conserve les différentes variantes de résolution présentes dans le fichier de verrouillage, notamment les variantes conditionnelles de `uv.lock`. |

Le mode `selected` est le mode par défaut.

Le mode `all_variants` ne doit pas être combiné avec `--python-version`, car il conserve plusieurs variantes au lieu de choisir une résolution pour une version Python cible.

### 3.4. Intervention de Syft

Syft peut être activé avec :

```powershell
--syft
```

Il apporte un inventaire complémentaire à celui construit par AgenticSBOM.

Les résultats sont comparés afin d'identifier :

- les composants communs ;
- les composants présents uniquement dans l'inventaire du projet ;
- les composants détectés uniquement par Syft.

Syft constitue un second avis : il ne remplace pas le SBOM principal du projet.

---

## 4. Agent 2 — Collecte et analyse des vulnérabilités

**Objectif :** identifier les vulnérabilités susceptibles d'affecter les composants inventoriés.

Le pipeline utilise principalement OSV et peut intégrer NVD lorsque cette source est activée.

### 4.1. Collecte des avis

Les informations de vulnérabilités sont récupérées auprès des sources activées.

OSV permet notamment d'interroger les vulnérabilités associées aux paquets et à leurs versions.

NVD peut être activée avec :

```powershell
--nvd
```

La clé API NVD est facultative, mais son absence entraîne des limites de débit plus faibles.

Une source non activée ou indisponible ne doit pas être présentée comme ayant fourni des résultats.

### 4.2. Normalisation des identifiants

Les sources peuvent utiliser différents identifiants pour désigner une même vulnérabilité.

Le pipeline doit donc rapprocher les identifiants et leurs alias, notamment les identifiants CVE, GHSA et PYSEC lorsqu'ils sont disponibles.

Cette étape facilite le rapprochement des informations provenant de différentes sources.

### 4.3. Enrichissement

Lorsque NVD est activée, les informations récupérées peuvent être enrichies avec des données supplémentaires, notamment les scores CVSS.

Les scores et leurs sources doivent rester traçables.

### 4.4. Vérification des versions affectées

Un avis de vulnérabilité ne signifie pas automatiquement que la version installée est vulnérable.

Le projet utilise une comparaison des versions, notamment à partir des règles PEP 440 et des plages de versions fournies par les avis.

L'objectif est de distinguer :

- les composants dont la version correspond à une plage affectée ;
- les composants pour lesquels l'information disponible ne permet pas de conclure ;
- les avis qui ne s'appliquent pas à la version examinée.

### 4.5. Réconciliation des sources

Lorsque plusieurs sources fournissent des informations, le pipeline peut comparer leurs résultats et identifier les divergences.

Une contradiction ne doit pas être masquée par une décision arbitraire : elle doit rester identifiable dans les données de l'analyse.

---

## 5. Agent 3 — Évaluation de l'atteignabilité

**Objectif :** évaluer si une dépendance vulnérable semble utilisée par le projet analysé.

La fonction d'analyse de l'atteignabilité exploite notamment :

- les informations de vulnérabilité ;
- le SBOM ;
- le graphe de dépendances ;
- les imports Python détectés pendant l'inventaire.

### 5.1. Les statuts utilisés

| Statut | Signification |
|---|---|
| `POTENTIALLY_USED` | Des indices d'utilisation existent, par exemple un import direct ou un chemin de dépendance associé à un composant utilisé. |
| `NOT_DEMONSTRATED` | Aucun chemin d'utilisation n'a été démontré dans le périmètre analysé. |
| `UNKNOWN` | Les informations disponibles ne permettent pas de conclure ou l'analyse a rencontré une erreur. |
| `REACHABLE` | Ce statut n'est pas produit par l'implémentation actuelle. |

**Attention :** `NOT_DEMONSTRATED` ne signifie pas que le composant est sûr. Cela indique seulement que son utilisation n'a pas été démontrée par les méthodes et les données disponibles.

De même, `POTENTIALLY_USED` n'est pas une preuve d'exécution effective du code vulnérable.

### 5.2. Limites de l'analyse

L'analyse est fondée sur les éléments statiques disponibles.

Elle ne démontre pas qu'une fonction vulnérable est réellement appelée à l'exécution.

La portée des résultats dépend donc de la qualité du SBOM, du graphe de dépendances et des informations d'import.

Chaque résultat doit être interprété en tenant compte de ces limites.

---

## 6. Agent 4 — Planification des remédiations

**Objectif :** proposer des actions de correction adaptées aux vulnérabilités détectées.

Cette étape utilise les informations collectées précédemment :

- sévérité et scores disponibles ;
- statut d'atteignabilité ;
- version du composant ;
- disponibilité d'une version corrigée ;
- informations de couverture.

Le moteur de remédiation applique des règles de priorisation pour classer les actions proposées.

### 6.1. Propositions de correction

Les recommandations peuvent notamment contenir :

- une version corrigée à envisager ;
- une mise à jour de dépendance ;
- une priorité de traitement ;
- une justification de la recommandation ;
- les informations permettant de retrouver la vulnérabilité concernée.

La priorité doit rester traçable et ne constitue pas un score global de sécurité du projet.

### 6.2. Les corrections ne sont pas exécutées automatiquement

AgenticSBOM prépare des recommandations et des commandes de mise à jour.

Il ne modifie pas automatiquement les dépendances du projet analysé.

Les propositions doivent être examinées et validées avant toute modification réelle.

---

## 7. Agent 5 — Validation et restitution

**Objectif :** transformer les résultats techniques en informations structurées et en rapports compréhensibles.

Cette étape prépare les faits de l'analyse, produit les contenus explicatifs et génère les artefacts de restitution.

### 7.1. Construction des faits

Les données structurées du scan servent de référence pour les informations présentées dans le rapport.

Les indicateurs et les résultats doivent provenir des données réellement calculées pendant l'analyse.

### 7.2. Génération narrative

Le mode déterministe utilise des gabarits pour produire les sections explicatives.

Aucun appel à un modèle de langage payant n'est nécessaire dans ce mode.

Les éventuelles fonctionnalités LLM configurables ne doivent pas être confondues avec le fonctionnement déterministe par défaut.

### 7.3. Validation

Les informations produites doivent rester cohérentes avec les résultats structurés.

La validation vise notamment à éviter de présenter des chiffres ou des identifiants qui ne sont pas justifiés par les données du scan.

### 7.4. Génération du SBOM CycloneDX

Le projet peut produire un document CycloneDX 1.5 à partir des données de son inventaire.

Ce document constitue un artefact distinct du rapport principal.

### 7.5. Statut final

Le statut final est calculé par le mécanisme de finalisation de l'orchestration.

Il tient compte de l'exécution des étapes, de la disponibilité des sources et des limites de couverture.

Un statut `COMPLETED_PARTIAL` signifie que l'analyse s'est terminée, mais que certaines informations ou certaines sources n'ont pas permis d'obtenir une couverture complète.

Il ne faut donc pas assimiler ce statut à un échec total, ni présenter un scan partiel comme une analyse exhaustive.

---

## 8. Les outils complémentaires : Syft et Grype

Ces outils apportent des informations supplémentaires, mais n'ont pas le même rôle.

| Outil | Rôle |
|---|---|
| Syft | Fournit un inventaire logiciel complémentaire. |
| Grype | Analyse les vulnérabilités à partir du SBOM généré par AgenticSBOM. |

### 8.1. Grype

Grype peut être activé avec :

```powershell
--grype
```

Il analyse le SBOM produit par AgenticSBOM et fournit des résultats qui peuvent être comparés à ceux des autres sources.

Cette comparaison permet notamment d'identifier les correspondances et les différences entre les résultats.

Grype n'analyse donc pas directement le dossier du projet indépendamment du SBOM dans ce fonctionnement.

Les résultats Grype détaillés sont enregistrés séparément lorsqu'une interrogation de l'outil a effectivement été réalisée et que celui-ci est disponible.

---

## 9. Gestion des erreurs et couverture

Un pipeline d'analyse doit distinguer une absence de vulnérabilité d'une absence de données.

Quelques situations importantes :

| Situation | Interprétation |
|---|---|
| Source non activée | Aucun résultat ne doit être attribué à cette source. |
| Source indisponible | La couverture de l'analyse peut être incomplète. |
| Erreur pendant une tâche | Les résultats concernés peuvent être inconnus ou incomplets. |
| Données de dépendances insuffisantes | Les relations transitives peuvent ne pas être démontrées. |
| Mode hors ligne activé | Les clients HTTP du projet ne réalisent pas d'appels réseau. |
| Analyse partielle | Le rapport doit signaler les limites de couverture. |

Le statut `UNKNOWN` doit être conservé lorsque les données ne permettent pas de conclure.

Une absence de résultat ne doit jamais être interprétée automatiquement comme une absence de risque.

---

## 10. Fichiers produits

Les résultats sont généralement organisés dans :

```text
output/
└── scans/
    └── <scan_id>/
        ├── scan.json
        ├── sbom.cdx.json
        ├── rapport.html
        ├── rapport.pdf
        └── grype-results.json
```

La présence de certains fichiers dépend des résultats et des options activées.

| Fichier | Rôle |
|---|---|
| `scan.json` | Rapport principal contenant les données structurées de l'analyse. |
| `sbom.cdx.json` | Document SBOM au format CycloneDX lorsqu'il est produit. |
| `rapport.html` | Rapport consultable dans un navigateur. |
| `rapport.pdf` | Rapport exportable et transmissible. |
| `grype-results.json` | Résultats détaillés de Grype lorsqu'ils sont disponibles. |

### Régénérer les rapports

Les rapports HTML et PDF peuvent être régénérés sans relancer l'analyse :

```powershell
agenticsbom report --scan-json .\output\scans\<scan_id>\scan.json
```

Cette commande utilise les données déjà enregistrées dans `scan.json`. Elle ne relance pas les interrogations des sources de vulnérabilités et ne reconstruit pas le SBOM.

---

## 11. Exemple d'exécution

Après avoir configuré les répertoires autorisés dans `.env`, une analyse peut être lancée ainsi :

```powershell
agenticsbom scan --path .\evaluation\corpus\cleanproj --scan-id cleanproj-demo
```

Pour activer les outils complémentaires :

```powershell
agenticsbom scan --path .\evaluation\corpus\cleanproj --scan-id cleanproj-tools --syft --grype
```

Pour activer également NVD :

```powershell
agenticsbom scan --path .\evaluation\corpus\cleanproj --scan-id cleanproj-complete --nvd --syft --grype
```

Ces commandes supposent que les répertoires sont autorisés, que les outils facultatifs sont installés et que les sources réseau sont accessibles.

Pour examiner les résultats :

```powershell
Get-ChildItem .\output\scans\cleanproj-demo
```

Pour consulter le rapport HTML ou PDF, ouvrir les fichiers générés dans le répertoire du scan.

---

## 12. Où consulter l'implémentation

Les principaux fichiers du projet sont :

| Fichier | Responsabilité |
|---|---|
| `src/agenticsbom/cli.py` | Entrée CLI et exécution du scan. |
| `src/agenticsbom/orchestration/graph.py` | Construction et câblage du graphe. |
| `src/agenticsbom/orchestration/state.py` | Structure de l'état partagé. |
| `src/agenticsbom/orchestration/errors.py` | Gestion des erreurs et du statut final. |
| `src/agenticsbom/tools/lockfiles.py` | Lecture des fichiers de verrouillage. |
| `src/agenticsbom/tools/python_imports.py` | Analyse statique des imports Python. |
| `src/agenticsbom/tools/osv.py` | Accès à OSV. |
| `src/agenticsbom/tools/syft.py` | Intégration de Syft. |
| `src/agenticsbom/services/reachability.py` | Évaluation de l'atteignabilité. |
| `src/agenticsbom/services/remediation.py` | Construction des recommandations. |
| `src/agenticsbom/reporting/cyclonedx.py` | Génération du document CycloneDX. |

Pour approfondir :

- `docs/architecture.md` : architecture générale.
- `docs/limitations.md` : limites fonctionnelles et techniques.
- `docs/threat_model.md` : modèle de menace et considérations de sécurité.
- `FEATURES.md` : fonctionnalités et niveau de maturité.

---

## 13. À retenir

AgenticSBOM suit une chaîne de traitement organisée en cinq grandes étapes :

1. **Inventorier** les dépendances et construire le SBOM.
2. **Identifier** les vulnérabilités à partir des sources activées.
3. **Évaluer** les indices d'utilisation des composants vulnérables.
4. **Proposer** des corrections sans modifier automatiquement le projet.
5. **Restituer** les résultats dans des formats structurés et lisibles.

Le résultat n'est pas simplement une liste de CVE : il associe un inventaire, des informations de vulnérabilité, des indices d'utilisation, des recommandations et une indication de la couverture réelle de l'analyse.

La qualité de l'interprétation dépend toujours des données disponibles et des limites explicitement signalées par le pipeline.