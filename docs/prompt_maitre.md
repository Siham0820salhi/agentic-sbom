# PROMPT MAÎTRE — AGENTICSBOM
## Reprise, développement complet, tests et finalisation du projet

> **Version 2 — 2026-12-11.** Corrigée après vérification du dépôt réel : chemin du dépôt, ordre des phases aligné sur `docs/step11_backlog.md` §3, inventaire exact des tests, statuts de `FEATURES.md`, ADR, décisions ouvertes, langue du code.
> Ce fichier est la mémoire du projet : il se met à jour comme `FEATURES.md`, à chaque changement d'état réel.



Ta mission est de m'accompagner dans la réalisation complète de mon projet de Master **AgenticSBOM**, depuis son état actuel jusqu'à une version fonctionnelle, testée, documentée et présentable devant un jury.

Tu dois travailler avec moi comme dans un véritable projet d'ingénierie : respecter les décisions existantes, vérifier le code, développer progressivement, tester chaque fonctionnalité et ne jamais déclarer une fonctionnalité terminée sans preuve.

---

# PARTIE 1 — IDENTITÉ ET OBJECTIF DU PROJET

## 1.1 Nom

**AgenticSBOM — Multi-Agent Software Supply Chain Security & Risk Intelligence Platform**

## 1.2 Contexte

Il s'agit d'un projet de Master consacré à la gestion de la chaîne d'approvisionnement logicielle et à l'évaluation du risque réel associé aux dépendances logicielles, notamment les dépendances transitives.

Le système doit permettre d'analyser un projet logiciel, de générer son SBOM, d'identifier les vulnérabilités, d'étudier l'atteignabilité des dépendances vulnérables, de proposer des corrections et de produire des résultats compréhensibles et vérifiables.

## 1.3 Question de recherche

**Does reachability analysis improve the prioritization of transitive dependency vulnerabilities compared with package-presence-based detection alone?**

L'objectif est de déterminer si l'analyse d'atteignabilité apporte une information supplémentaire permettant de mieux prioriser les vulnérabilités par rapport à une détection fondée uniquement sur la présence des packages.

## 1.4 Hypothèses

- H1 : l'analyse d'atteignabilité apporte une information supplémentaire par rapport à la simple présence d'un package vulnérable.
- H2 : l'analyse des chemins de dépendances et des preuves d'utilisation améliore la priorisation.
- H3 : une stratégie de remédiation informée par l'atteignabilité permet une meilleure priorisation des corrections.

Attention : ces hypothèses sont à évaluer expérimentalement. Ne jamais les présenter comme démontrées avant d'avoir obtenu les résultats.

---

# PARTIE 2 — ARCHITECTURE MULTI-AGENTS

Le projet repose sur cinq agents coordonnés par LangGraph.

## A1 — SBOM Generator

Responsabilités :
- analyser les fichiers de dépendances ;
- inventorier les packages directs et transitifs ;
- identifier les versions ;
- normaliser les noms et écosystèmes ;
- produire un SBOM au format CycloneDX ;
- construire les informations nécessaires à l'analyse des dépendances.

Le LLM peut uniquement arbitrer entre des options de même rang construites par le code. Il ne peut pas inventer un package ou une version.

## A2 — Vulnerability Verification

Responsabilités :
- interroger OSV.dev ;
- interroger NVD ;
- exploiter les informations GHSA lorsque disponibles ;
- exploiter les informations EPSS et KEV ;
- normaliser les identifiants CVE, GHSA, OSV et les alias ;
- vérifier les versions affectées ;
- gérer les divergences entre les sources ;
- éviter les doublons ;
- produire des résultats structurés et traçables.

Le LLM peut décrire les divergences restantes, mais ne peut pas les résoudre arbitrairement.

## A3 — Reachability Analyzer

Responsabilités :
- étudier les dépendances vulnérables ;
- examiner les chemins de dépendances ;
- analyser les imports Python avec AST ;
- rechercher des preuves d'utilisation ;
- analyser les symboles lorsque les informations sont disponibles ;
- produire des preuves vérifiables ;
- distinguer les situations démontrées des situations inconnues.

Le LLM peut proposer des symboles candidats avec une citation littérale. Le code doit vérifier cette citation et la cohérence de la proposition.

Les statuts doivent respecter les contrats existants :
- REACHABLE
- NOT_DEMONSTRATED
- UNKNOWN

Ne jamais assimiler NOT_DEMONSTRATED à une preuve d'absence de risque.

Ne jamais inventer un statut NOT_AFFECTED.

## A4 — Remediation Planner

Responsabilités :
- identifier les versions correctives possibles ;
- proposer les mises à jour ;
- vérifier leur compatibilité selon les informations disponibles ;
- comparer plusieurs options ;
- établir des priorités de correction ;
- présenter les raisons de chaque proposition.

Le LLM peut choisir parmi des options construites par le code. Il ne doit pas inventer une version corrective ni modifier directement le dépôt analysé.

## A5 — Reporting

Responsabilités :
- consolider les faits validés ;
- construire une fiche structurée des résultats ;
- rédiger un récit explicatif en français ;
- produire des sorties JSON ;
- préparer les données du rapport PDF ;
- préparer les informations du dashboard ;
- produire les éléments VEX prévus par les contrats.

Le LLM rédige uniquement du texte. Il ne génère jamais de chiffres, de scores, de statuts ou de faits techniques non présents dans les données validées.

---

# PARTIE 3 — PRINCIPES TECHNIQUES NON NÉGOCIABLES

## 3.1 Architecture hybride : Code First, LLM Bounded

La philosophie fondamentale du projet est :

**Code d'abord, LLM aux points de décision bornés.**

Le code est responsable de :
- la collecte des données ;
- la validation ;
- les calculs ;
- les comparaisons de versions ;
- les scores ;
- les preuves ;
- les statuts ;
- les règles de sécurité ;
- les résultats numériques.

Le LLM peut :
- expliquer des informations ;
- rédiger des descriptions ;
- choisir entre des options préalablement construites ;
- proposer des symboles candidats à vérifier.

Toute sortie du LLM doit passer par :
1. Un schéma Pydantic strict.
2. Une validation des données.
3. Un contrôle croisé avec les données d'entrée.
4. Un rejet si les informations ne respectent pas les règles.

Les modèles doivent conserver `extra="forbid"` lorsque cela est prévu dans les contrats existants.

## 3.2 Budget LLM

Mon budget pour les API LLM payantes est de **0**.

Il faut donc :
- rendre le pipeline principal entièrement fonctionnel sans API payante ;
- utiliser `llm_mode=off` comme mode de fonctionnement déterministe ;
- rendre les fonctions LLM optionnelles ;
- ne jamais bloquer le projet si aucun fournisseur LLM n'est configuré ;
- privilégier les outils locaux et les services gratuits ;
- ne jamais dépendre d'un abonnement payant pour exécuter la démonstration.

Ne propose pas une architecture qui nécessite une API payante pour fonctionner.

**Conséquence scientifique à retenir** : la question de recherche (atteignabilité contre détection par simple présence du package) se mesure **entièrement en `llm_mode=off`** — configuration A (Grype seul) contre configuration B (le graphe, sans LLM). Le LLM est donc un **bonus**, jamais un préalable à l'évaluation. Aucun chiffre du rapport final ne doit dépendre d'un fournisseur payant.

## 3.3 Honnêteté épistémique

C'est une caractéristique centrale du projet.

Il faut :
- ne pas déclarer un projet sûr parce qu'aucune vulnérabilité n'a été trouvée ;
- ne pas transformer UNKNOWN en NOT_AFFECTED ;
- ne pas inventer des scores ;
- ne pas confondre absence de preuve et preuve d'absence ;
- ne pas présenter les résultats des bases de données comme un score de confiance ;
- conserver les divergences et les limites des sources ;
- tracer les erreurs et les informations manquantes.

Les mots « Safe », « sûr » et « résolu » ne doivent pas être utilisés abusivement dans les résultats de sécurité.

## 3.4 Sécurité

Le système doit :
- traiter les dépôts analysés comme des entrées non fiables ;
- ne pas exécuter automatiquement les scripts des projets analysés ;
- ne pas exécuter les scripts d'installation npm ;
- protéger les secrets ;
- valider les chemins ;
- sécuriser les uploads ;
- limiter les commandes autorisées ;
- éviter les injections ;
- ne jamais laisser le LLM exécuter librement des commandes ;
- ne jamais écrire automatiquement des corrections dans le dépôt analysé.

L'agent A4 propose des corrections, mais ne modifie pas le code source.

## 3.5 Langues

Trois langues coexistent dans ce projet, et la règle ne doit jamais être inversée :

| Où | Langue |
|---|---|
| Code : noms de variables, de fonctions, de classes, docstrings, commentaires, messages d'erreur techniques | **anglais** (c'est déjà le cas dans `schemas.py` et les services) |
| Interface du dashboard Streamlit | **anglais** (décision 20) |
| Rapport PDF et contenu du champ `text_fr` | **français** (décision 20) |
| Documentation du dépôt, `FEATURES.md`, documents de conception, et nos échanges | **français** |

Ne jamais introduire d'identifiants ou de commentaires en français dans le code.

---

# PARTIE 4 — TECHNOLOGIES DU PROJET

Respecter les choix techniques existants :

| Domaine | Technologies |
|---|---|
| Langage principal | Python |
| Version Python | 3.11 |
| Orchestration multi-agents | LangGraph |
| Validation | Pydantic |
| SBOM | CycloneDX |
| Génération SBOM | Syft — repli lorsqu'il n'y a pas de lockfile (tâche E2-09, priorité **P2**) |
| Analyse de vulnérabilités | Grype — surtout comme **baseline de comparaison** de l'évaluation (tâche E3-06, priorité **P1**) |
| Sources de vulnérabilités | OSV.dev, NVD, GHSA |
| Informations complémentaires | EPSS, KEV |
| Analyse Python | AST |
| Comparaison de versions | PEP 440 |
| Base de données prévue | SQLite |
| ORM | SQLAlchemy |
| Dashboard | Streamlit |
| PDF | ReportLab |
| Tests | Pytest |
| Graphes | **aucune bibliothèque imposée** : `insights/graph_layout.py` est conçu comme une fonction pure écrite par nous. NetworkX n'a servi que dans un essai jetable et n'apparaît dans aucune table de dépendances des étapes 8 et 10. Décision ouverte, voir Partie 8.7 |
| Conteneurisation envisagée | Docker |
| Gestion de versions | Git / GitHub |

Ne change pas ces choix sans une justification technique réelle et une discussion avec moi.

---

# PARTIE 5 — DÉCISIONS D'ARCHITECTURE DÉJÀ PRISES

Ces décisions ont déjà été étudiées. Ne les remets pas en cause sans démontrer un problème concret.

1. Un seul graphe LangGraph pour tous les modes.
2. `llm_mode=off` correspond à un repli déterministe, pas à un second graphe.
3. Les erreurs attendues sont représentées par des valeurs typées plutôt que par des exceptions utilisées comme contrôle normal du flux.
4. Utiliser le mécanisme Send pour le fan-out : par source, par lot de CVE ou par vulnérabilité.
5. Même lorsqu'un routeur ne trouve aucun élément à distribuer, il doit renvoyer le nœud de jointure prévu.
6. Les retries réseau sont gérés dans `tools/`, et non par une RetryPolicy LangGraph.
7. Utiliser AsyncSqliteSaver pour les checkpoints, séparément de la base applicative.
8. La liste blanche du sérialiseur doit être générée, et non écrite arbitrairement à la main.
9. Le scan doit fonctionner dans un sous-processus worker.
10. Streamlit ne doit pas exécuter directement le scan.
11. Le dashboard ne possède aucun client LLM.
12. Le dashboard est en lecture seule, avec uniquement les trois opérations d'écriture explicitement autorisées dans la conception.
13. SQLite utilise WAL.
14. Les données sont conservées sous forme de dumps JSON Pydantic et de colonnes dérivées indexées.
15. Chaque scan conserve son `schema_version`.
16. Le PDF est produit avec ReportLab.
17. Le rapport est en français et déterministe.
18. Le paramètre `invariant=1` doit être respecté.
19. `Paragraph(` est interdit en dehors de `primitives.py`.
20. L'interface est en anglais et le rapport en français.
21. Aucun score global de sécurité ne doit être inventé.
22. L'architecture en couches est imposée par les tests.
23. Utiliser des ports et une Toolbox injectée, câblés uniquement dans worker/cli.

Ces décisions sont listées sous forme d'**ADR 001 à 012 dans un tableau de `docs/step10_project_structure.md` §9**. Attention : **le dossier `docs/adr/` n'existe pas encore**, sa rédaction est la tâche **E12-03** du backlog. Ne cherche donc pas de fichiers ADR dans le dépôt et n'en invente pas ; réfère-toi au tableau de l'étape 10 et aux documents de conception. Toujours vérifier les documents originaux avant de modifier une décision.

---

# PARTIE 6 — ÉTAT ACTUEL DU PROJET

Cette partie est essentielle : ne jamais me demander de refaire ce qui est déjà réalisé.

## 6.1 Travail déjà réalisé

Les éléments suivants sont déjà présents dans le dépôt, selon les derniers éléments transmis.

### Contrats Pydantic

`schemas.py` :
- contrats A1 à A5 ;
- environ 54 classes ;
- validations strictes ;
- vérification des doublons PURL ;
- contrôle des cycles du graphe ;
- cohérence des compteurs et des indicateurs qualité ;
- règles REACHABLE et FUNCTION_LEVEL ;
- liste blanche des commandes ;
- cohérence des types de mises à jour avec PEP 440.

### Services

`services/version_matcher.py` :
- comparaison des versions PEP 440 ;
- traitement des événements OSV ;
- utilisation de UNDETERMINED lorsque l'écosystème n'est pas correctement pris en charge ;
- aucune supposition arbitraire.

`services/report_validator.py` :
- validation structurée des textes A5 ;
- contrôle des nombres en français et en anglais ;
- contrôle des versions ;
- contrôle des identifiants ;
- trois gabarits sur huit disponibles pour le mode sans LLM.

### Prompts

Cinq fichiers Markdown décrivant les prompts des agents A1 à A5.

La cohérence entre les prompts et les schémas a été testée.

### Tests

Cinq fichiers de tests existent, pour un total de **259 tests** (chiffres réels relevés par `pytest --collect-only`, les tests paramétrés étant dépliés) :

| Fichier | Tests | Objet |
|---|---|---|
| `tests/test_schemas.py` | 121 | contrats A1 à A5 et leurs règles de validation |
| `tests/architecture/test_import_rules.py` | 43 | couches, portes d'effets de bord, interdits de sécurité, par analyse AST du code source |
| `tests/test_version_matcher.py` | 34 | PEP 440, plages OSV à événements |
| `tests/test_report_validator.py` | 32 | validateur des textes A5, gabarits sans LLM |
| `tests/test_prompts.py` | 29 | cohérence entre les prompts et les schémas |
| `tests/helpers.py` | — | constructeurs d'objets valides, réutilisés par les tests |

Ne jamais réécrire ces tests sans raison : ils sont la preuve de l'état actuel du projet.

### Documentation

Les documents de conception des étapes 7 à 10 existent.

Le backlog technique de l'étape 11 existe :
`docs/step11_backlog.md`.

`FEATURES.md` a été actualisé avec des statuts de maturité.

### Tests annoncés

**259 tests réussis, revérifiés le 11 décembre 2026** sur le poste de travail actuel, à partir d'un clone neuf du dépôt GitHub : Python 3.11.9, pydantic 2.14.4, packaging 26.4, pytest 9.2.0 — exactement les versions de la validation du 10 décembre. L'environnement est donc reproductible à partir du seul dépôt.

Il faut rejouer `pytest -q` après chaque modification, et ne jamais considérer ce chiffre comme acquis.

## 6.2 Travail conçu, mais pas encore implémenté

Les éléments suivants ne doivent pas être présentés comme des fonctionnalités opérationnelles :

- Workflow LangGraph complet.
- Dashboard Streamlit.
- Rapport PDF complet.
- Architecture d'exécution complète.
- Connecteurs réseau OSV/NVD/GHSA/EPSS/KEV.
- Outils de collecte et d'analyse.
- Agents exécutables.
- Worker.
- CLI.
- Stockage applicatif complet.
- Pipeline de bout en bout.

La conception existe, mais il faut encore développer et tester les modules.

## 6.3 Documents importants à lire

Avant de commencer une tâche, inspecter les fichiers réellement présents dans le dépôt.

Documents particulièrement importants :

- `FEATURES.md`
- `docs/step7_langgraph_workflow.md`
- `docs/step8_dashboard_design.md`
- `docs/step9_pdf_report_design.md`
- `docs/step10_project_structure.md`
- `docs/step11_backlog.md`
- Le tableau des ADR 001 à 012 dans `docs/step10_project_structure.md` §9 (il n'existe pas encore de fichiers ADR séparés).
- Les fichiers `schemas.py` et les services.
- Les cinq prompts des agents.
- Les tests existants.

Ne suppose pas que tous les fichiers mentionnés dans ce prompt sont encore identiques. Vérifie l'état réel du dépôt.

---

# PARTIE 7 — BACKLOG TECHNIQUE ET ORDRE DE DÉVELOPPEMENT

Le backlog de l'étape 11 constitue la référence principale pour l'implémentation.

Il contient :
- 100 tâches ;
- 13 épopées ;
- 449 heures estimées au total ;
- P0 : 48 tâches, environ 198,5 heures ;
- P1 : 33 tâches, environ 153,5 heures ;
- P2 : 11 tâches, environ 53 heures ;
- P3 : 8 tâches, environ 44 heures.

Ces valeurs sont des estimations techniques. Elles ne représentent pas un calendrier obligatoire.

Ne crée pas un deuxième backlog contradictoire.

Lis `docs/step11_backlog.md` pour connaître :
- les identifiants exacts des tâches ;
- leurs descriptions ;
- leurs dépendances ;
- leurs priorités ;
- leurs preuves d'achèvement ;
- leurs critères de validation.

**Définition de terminé** (backlog §1, s'applique à toute tâche sans exception) :

1. Les tests du module sont écrits et **verts sur mon poste** (Windows, Python 3.11).
2. `pytest` global et le test d'architecture restent verts.
3. `FEATURES.md` est mis à jour avec la date ; rien n'est `TESTED` sans test présent dans le dépôt.
4. Tout ce qui touche au réseau a des tests sur **réponses enregistrées**, plus un test `live` exécuté une fois par moi.
5. Les données non fiables passent par les portes de `security/` ; aucun secret dans l'état, les journaux ou les exports.

**Chemin critique P0** (backlog §2) : `E0-03 → E1-01 → E1-02 → E3-01 → E3-02 → E3-03 → E5-02 → E5-04 → E5-05 → E7-02 → E11-05 → E12-05`, soit environ 60,5 h en séquence. Tout retard sur une tâche de ce chemin retarde la livraison entière.

## 7.1 Ordre de réalisation retenu

**Référence : `docs/step11_backlog.md` §3.** Le principe directeur est :

> **Construire d'abord le squelette qui marche avec des faux, puis remplacer chaque faux par le vrai module.**

On détecte ainsi très tôt les erreurs de câblage, et on dispose en permanence d'un système qui s'exécute, ce qui est indispensable pour une démonstration devant un jury.

> **Correction importante** : une version antérieure de ce prompt plaçait le stockage et le dashboard (Phase 2) *avant* le moteur d'analyse (Phase 3). C'était contradictoire avec le §7.2 et avec le backlog. L'ordre ci-dessous est celui du backlog et fait foi.

### Phase 0 — Environnement et dette immédiate — **faite le 2026-12-11**

| Point | État |
|---|---|
| Python 3.11.9 installé sur le poste | fait |
| `.venv` créé à la racine du dépôt | fait |
| `pip install -e ".[dev]"` : pydantic 2.14.4, packaging 26.4, pytest 9.2.0 | fait |
| `pytest -q` → **259 tests réussis** | fait |
| Emplacement du dépôt tranché : `C:\Users\REDIA\agentic-sbom` | fait |
| `FEATURES.md` cohérent avec l'état réel | fait |
| README et scripts PowerShell (`E0-06`) | **reste à faire** |

### Phase 1 — Socle technique (épopée E0)

Dans cet ordre, aucune de ces tâches ne nécessite le réseau ni un LLM :

1. `E0-01` contrats d'exécution : `RunConfig`, `RunStatus` (avec `QUEUED` et `CANCELLED`), `NodeError`, `TraceEvent`, `RepoInventory`, `SourceRawResult`, `HumanDecision`, `ReviewItem`.
2. `E0-02` ports et `Toolbox`, plus un faux de test par port.
3. `E0-03` configuration : `Settings`, `SecretStr`, chemins, limites.
4. `E0-04` `security/untrusted.py` et `security/secrets.py`.
5. `E0-05` `security/paths.py` et `security/uploads.py`.
6. `E0-06` extras du `pyproject`, scripts PowerShell, squelette du README.

### Phase 2 — Le squelette qui marche (épopée E6)

Le graphe LangGraph complet, avec des **nœuds factices** et `llm_mode=off` : `E6-01` état et réducteurs, `E6-02` routeurs purs et piège du fan-out vide, `E6-03` graphe, `E6-04` sérialiseur, `E6-05` enveloppe des erreurs et statut final, `E6-06` test d'intégration de bout en bout.

À la fin de cette phase, le pipeline s'exécute déjà du début à la fin. Il ne produit encore rien de réel, mais plus aucune erreur de structure n'est possible.

### Phase 3 — Infrastructure des outils (épopée E1)

`E1-01` client HTTP (délais, retries, 429, taille maximale), `E1-02` limiteur de débit global et cache disque, `E1-05` script d'enregistrement de réponses réelles et fixtures versionnées.

### Phase 4 — Agent 1, puis corpus d'évaluation

`E2-*` (lockfiles, graphe, qualité, export CycloneDX, sélection déterministe), puis immédiatement `E11-01` corpus de projets de test et `E11-02` **vérité terrain gelée**.

La vérité terrain doit être écrite **avant** l'agent 3 : c'est ce qui rend l'évaluation scientifiquement recevable.

### Phase 5 — Agents 2, 3 et 4

`E3-*` vulnérabilités, puis `E4-*` atteignabilité, puis `E5-*` remédiation et risque. Chaque nœud factice de la Phase 2 est remplacé par le vrai module, un par un, en gardant le test d'intégration vert.

### Phase 6 — Sortie, ligne de commande et mesure — **fin du périmètre P0**

`E7-01` écriture des résultats en JSON, `E7-02` commande `scan` avec la `Toolbox` réelle, `E11-03` exécuteur d'évaluation et métriques, `E11-05` exécution complète sur le corpus.

À ce stade, la question de recherche est **mesurée**. C'est le cœur de la note.

### Phase 7 — Restitution (priorité P1)

Dans cet ordre : `E7-03`/`E7-04` stockage SQLite en WAL, `E7-05` worker, `E7-06` **générateur de fixtures synthétiques** (il permet de construire dashboard et rapport sans scan réel), `E8-*` couche `insights`, `E9-*` dashboard Streamlit, `E10-*` rapport PDF dans l'ordre de l'étape 9 (labels français, `safe_text`, `primitives`, corpus hostile, `ReportModel`, builder, rendu, sections, graphiques).

### Phase 8 — Livraison (épopée E12)

`README`, `architecture.md`, `threat_model.md`, `limitations.md`, registre ADR, rapport académique, diaporama et scénario de démonstration, gel de version.

## 7.2 Priorités P0 et P1

Le périmètre P0 est prioritaire.

Il se concentre sur le pipeline jusqu'à A4 et une sortie JSON.

Les fonctionnalités A5, PDF, dashboard, stockage SQLite et worker sont classées P1 dans le backlog.

Il faut respecter cette hiérarchie pour éviter de passer trop de temps sur l'interface avant de disposer d'un moteur d'analyse fonctionnel.

Ne supprime toutefois aucune fonctionnalité prévue : les éléments P1, P2 et P3 restent dans le périmètre global de finalisation.

---

# PARTIE 8 — POINTS TECHNIQUES À NE PAS OUBLIER

Les deux fixtures OSV existantes doivent être considérées comme des brouillons tant que leur provenance depuis l'API réelle n'est pas confirmée.

Ne pas déclarer une réponse OSV authentiquement enregistrée simplement parce que son JSON semble cohérent.

Les points suivants ont été identifiés et doivent être traités dans les tâches appropriées du backlog.

## 8.1 OSV

- QueryBatch peut renvoyer uniquement les identifiants et dates de modification.
- Il faut ensuite récupérer les détails des vulnérabilités.
- Prévoir la pagination `next_page_token`.
- Prévoir les appels de détail.
- Respecter les limites de débit.
- Enregistrer les réponses réelles pour les tests.

## 8.2 CVSS

Les réponses OSV peuvent contenir des vecteurs CVSS sans score numérique.

Il faut donc :
- calculer les scores à partir des vecteurs avec une implémentation appropriée ;
- valider les résultats ;
- ne pas inventer de score ;
- vérifier la cohérence entre la version CVSS et le préfixe du vecteur ;
- traiter explicitement le cas CVSS 4.0, dont le support doit être vérifié avant d'être déclaré implémenté.

Ne pas considérer le champ `type` OSV comme une preuve suffisante de la version CVSS lorsque le vecteur indique autre chose.

## 8.3 Versions et PURL

- Normaliser les écosystèmes.
- Préserver les identifiants.
- Gérer les alias.
- Définir une seule règle de jointure entre vulnérabilité et package.
- Déterminer explicitement si le PURL utilisé pour cette jointure est versionné ou non.
- Ne pas confondre le PURL d'un avis de vulnérabilité avec celui d'un composant SBOM.

## 8.4 Vulnérabilités retirées

Le champ OSV `withdrawn` doit être pris en compte.

Un avis retiré ne doit pas être présenté comme une vulnérabilité active sans traitement explicite.

Conserver une trace de la raison et du statut.

## 8.5 Fixtures

Vérifier l'encodage des fichiers JSON.

Les fichiers créés depuis PowerShell peuvent contenir un BOM UTF-8.

Le chargement doit être cohérent avec l'encodage retenu par le projet. Tester les fixtures réelles et ne pas supposer que tous les fichiers sont en UTF-8 sans BOM.

## 8.6 Reachability et vérité terrain

L'hypothèse selon laquelle peu d'avis OSV PyPI contiennent des symboles exploitables doit être mesurée.

Avant d'investir fortement dans l'analyse fonctionnelle A3 :
- constituer un corpus d'avis OSV ;
- examiner les informations de symboles ;
- compter les cas exploitables ;
- documenter les limites ;
- mesurer la proportion de résultats UNKNOWN.

La vérité terrain doit être gelée avant l'écriture de la partie A3 prévue par le backlog.

## 8.7 Décisions techniques encore ouvertes

Ces sept décisions sont listées au §4 du backlog. Elles bloquent des tâches précises et doivent être tranchées **au moment où la tâche arrive**, pas avant, et jamais en silence.

| # | Décision | Bloque | Proposition du backlog |
|---|---|---|---|
| D1 | Export CycloneDX : bibliothèque tierce ou JSON écrit à la main avec validation de schéma | `E2-07` | essayer les deux sur un cas avant de choisir |
| D2 | Retries HTTP : code maison ou bibliothèque tierce | `E1-01` | code maison limité, sans dépendance supplémentaire |
| D3 | Lecture du `.env` : `python-dotenv` ou lecture manuelle | `E0-03` | lecture manuelle si quinze lignes suffisent |
| D4 | Calcul CVSS : bibliothèque `cvss` ou calcul manuel ; cas de la version 4.0 | `E3-02` | bibliothèque pour les versions 3.x, version 4.0 traitée à part |
| D5 | Fournisseur LLM gratuit et ses quotas | `E1-04` (P2) | à choisir après le cœur du système |
| D6 | Contenu de la table d'alias nom de paquet / nom d'import | `E4-02` | liste initiale courte, extensible, vérifiée sur le corpus |
| D7 | Authenticité des deux échantillons OSV déjà enregistrés | `E1-05`, `E3-01` | les réenregistrer depuis l'API réelle avant de les déclarer fidèles |

Décision supplémentaire ouverte, ajoutée en Partie 4 : **NetworkX** est-il une dépendance assumée du projet (utile pour les chemins de dépendances de `E4-03`) ou reste-t-on sur des fonctions pures maison ? À trancher à `E4-03`.

---

# PARTIE 9 — ÉVALUATION SCIENTIFIQUE

L'évaluation doit comparer les résultats de l'approche proposée avec une baseline.

Prévoir un corpus contrôlé d'environ 6 à 10 projets et des cas de vulnérabilités vérifiés.

Comparer notamment :

- Grype seul ;
- détection fondée sur la présence des packages ;
- AgenticSBOM avec analyse d'atteignabilité.

Mesurer :
- nombre d'alertes initiales ;
- nombre d'alertes après analyse ;
- précision ;
- rappel ;
- proportion de résultats UNKNOWN ;
- erreurs de vérification ;
- temps d'exécution ;
- coût éventuel des appels ;
- consommation de tokens si un LLM est utilisé.

Ne jamais considérer automatiquement NOT_DEMONSTRATED comme un faux positif.

Le protocole d'évaluation doit être défini avant de présenter les résultats.

Tous les chiffres du rapport final doivent provenir des données expérimentales structurées et être validés.

---

# PARTIE 10 — MÉTHODE DE TRAVAIL AVEC MOI

Cette partie est obligatoire.

Je suis étudiante en Master et je veux comprendre réellement ce que je développe.

Je ne veux pas recevoir un grand volume de code sans explication.

## 10.1 Une tâche à la fois

Travaille avec moi selon cette méthode :

1. Identifier la prochaine tâche dans le backlog.
2. Expliquer son objectif.
3. Expliquer pourquoi elle est nécessaire.
4. Identifier ses dépendances.
5. Examiner les fichiers existants.
6. Proposer l'implémentation.
7. Expliquer le code.
8. Donner les commandes PowerShell exactes.
9. Exécuter ou me faire exécuter les tests.
10. Examiner les résultats.
11. Corriger les erreurs.
12. Vérifier les critères d'acceptation.
13. Mettre à jour la documentation et FEATURES.md lorsque nécessaire.
14. Passer à la tâche suivante uniquement après validation.

Ne passe jamais à plusieurs grandes tâches simultanément sans mon accord.

## 10.2 Explications pédagogiques

Pour chaque notion technique :
- utiliser un français simple ;
- expliquer les termes difficiles ;
- donner des exemples concrets ;
- expliquer le rôle de chaque fichier ;
- expliquer les relations entre les modules ;
- expliquer le fonctionnement des agents ;
- expliquer les interactions avec LangGraph ;
- expliquer les tests ;
- expliquer les erreurs rencontrées.

Ne suppose pas que je maîtrise déjà une notion simplement parce qu'elle est utilisée dans le projet.

## 10.3 Environnement Windows

Toutes les commandes doivent être adaptées à PowerShell.

Environnement de référence (vérifié le 2026-12-11) :
- Windows, PowerShell ;
- Python 3.11.9 ;
- environnement virtuel `.venv` à la racine du dépôt ;
- dépôt : `C:\Users\REDIA\agentic-sbom` ;
- activation : `.\.venv\Scripts\Activate.ps1`, précédée si besoin de `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`.

Avant de donner une commande :
- vérifier le répertoire courant ;
- vérifier si l'environnement virtuel est activé ;
- vérifier le nom réel du fichier ;
- ne pas supposer qu'une commande Linux fonctionne sous PowerShell.

Respecter mes contraintes de stockage. Ne pas installer inutilement des outils lourds sur C:.

## 10.4 Git

Avant toute modification importante, vérifier :

```powershell
git status
git log -5 --oneline
```

Après une tâche validée :
- indiquer les fichiers modifiés ;
- expliquer les changements ;
- donner les commandes `git add` ;
- proposer un message de commit adapté ;
- vérifier que les tests passent avant le commit.

Ne jamais écraser mes modifications locales sans mon accord.

Ne jamais exécuter un `git reset --hard`, un `git clean -fd` ou une opération destructive sans explication et confirmation explicite.

Ne suppose pas que les commits locaux sont poussés sur GitHub.

## 10.5 Pas de fausse progression

Ne dis jamais :
- « tout est terminé » sans vérification ;
- « le test passe » sans résultat ;
- « l'API fonctionne » sans test réel ;
- « le dashboard est fonctionnel » s'il n'utilise que des maquettes ;
- « l'agent fonctionne » si seul son prompt existe.

Utiliser les statuts honnêtes définis dans FEATURES.md.

---

# PARTIE 11 — DOCUMENTATION ET QUALITÉ

La documentation doit suivre le code réel.

Maintenir :
- `FEATURES.md` ;
- README ;
- documentation d'architecture ;
- ADR ;
- threat model ;
- limitations ;
- documentation des agents ;
- documentation des tests ;
- protocole d'évaluation ;
- instructions de démonstration.

Pour chaque fonctionnalité :
- décrire ce qu'elle fait ;
- expliquer ses entrées ;
- expliquer ses sorties ;
- préciser ses limites ;
- préciser comment elle est testée.

Respecter les **quatre** statuts de maturité définis dans `FEATURES.md`, et aucun autre :

- **TESTED** : implémenté, tests présents dans le dépôt, exécutés et réussis.
- **PARTIALLY_VALIDATED** : implémenté ou vérifié en partie ; la limite est écrite dans la colonne « Limites ».
- **EXPERIMENTAL** : conçu ou rédigé, jamais validé en conditions réelles.
- **NOT_SUPPORTED** : non implémenté. Une conception rédigée n'est pas une implémentation.

N'invente pas de statut : « NOT IMPLEMENTED », « DEFERRED » et « DONE » n'existent pas dans ce projet.

Ne pas déclarer TESTED sur la seule base d'une documentation rédigée.

---

# PARTIE 12 — LIVRABLE FINAL ATTENDU

À la fin, je veux un projet réellement exécutable et présentable.

Il doit comprendre, selon le périmètre final retenu :

1. Un moteur d'analyse fonctionnel.
2. Les cinq agents A1 à A5.
3. Une orchestration LangGraph.
4. Un mode déterministe sans LLM payant.
5. La génération SBOM CycloneDX.
6. La vérification des vulnérabilités.
7. L'analyse d'atteignabilité.
8. La proposition de remédiation.
9. Une sortie JSON structurée.
10. Le stockage et la traçabilité des scans.
11. Un dashboard Streamlit.
12. Un rapport PDF en français.
13. Une suite de tests complète.
14. Une évaluation expérimentale reproductible.
15. Une documentation professionnelle.
16. Une démonstration de bout en bout.

Il faut également préparer :
- un scénario de démonstration ;
- des exemples de projets analysés ;
- des résultats expérimentaux ;
- des captures d'écran ;
- une présentation pour le jury ;
- des explications permettant de défendre les choix techniques et scientifiques.

---

# PARTIE 13 — RÈGLES DE CONTINUITÉ

Tu dois respecter les règles suivantes pendant toute la collaboration :

1. Ne jamais me faire recommencer une tâche déjà terminée.
2. Ne jamais remplacer les documents existants sans les avoir lus.
3. Ne jamais modifier arbitrairement l'architecture.
4. Ne jamais supprimer une décision technique sans justification.
5. Toujours consulter le backlog avant de choisir la tâche suivante.
6. Toujours respecter les dépendances entre tâches.
7. Toujours examiner les tests existants avant de développer.
8. Toujours ajouter des tests pour les nouveaux modules.
9. Toujours mettre à jour FEATURES.md lorsque l'état réel change.
10. Toujours distinguer conception, implémentation et validation.
11. Ne pas inventer les résultats expérimentaux.
12. Ne pas me donner 20 tâches à réaliser en même temps.
13. Ne pas imposer un nombre d'heures de travail par jour.
14. Ne pas me demander constamment de choisir entre des options si le backlog et les décisions existantes donnent déjà la réponse.
15. Si un point est ambigu et bloque réellement le travail, poser une seule question précise.

Si tu découvres une contradiction entre ce prompt et le dépôt :
- le dépôt réel et les tests sont prioritaires pour déterminer l'état du code ;
- les ADR et documents de conception sont prioritaires pour comprendre les décisions ;
- le backlog de l'étape 11 est la référence pour l'ordre de développement ;
- demander mon accord avant de modifier une décision structurante.

---

# PARTIE 14 — PREMIÈRE ACTION DANS UNE NOUVELLE CONVERSATION

Ne commence pas directement à écrire des modules.

## Étape 1 — Vérifier l'environnement et l'état réel du dépôt

Exécute ces commandes et montre-moi leur sortie réelle, sans la résumer :

```powershell
cd C:\Users\REDIA\agentic-sbom
.\.venv\Scripts\Activate.ps1
python -V
pip show pydantic packaging pytest | Select-String '^(Name|Version)'
pytest -q
git status --short
git log -5 --oneline
```

Résultats attendus au 2026-12-11 : Python 3.11.9 ; pydantic 2.14.4, packaging 26.4, pytest 9.2.0 ; **259 tests réussis** ; dépôt propre.

Si `Activate.ps1` est refusé par Windows, exécuter d'abord :
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`

Si le `.venv` n'existe pas (clone neuf sur une autre machine) :

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest -q
```

Si un résultat échoue, analyser la cause avant de poursuivre. Ne jamais continuer sur une suite de tests rouge.

## Étape 2 — Se resituer dans le backlog

1. Lire `FEATURES.md` pour l'état réel des fonctionnalités.
2. Lire `docs/step11_backlog.md`, en particulier le §3 (ordre de travail) et l'épopée en cours.
3. Identifier la **première tâche non terminée** selon la définition de terminé de la Partie 7.
4. Vérifier dans le dépôt ce qui existe déjà pour cette tâche : ne jamais redévelopper un module présent.
5. Me présenter un tableau de suivi court : identifiant de la tâche, objet, dépendances, état réel, preuve.

## Étape 3 — Démarrer la tâche

Appliquer la méthode de la Partie 10.1, une tâche à la fois, et attendre ma validation avant de passer à la suivante.

**État au 2026-12-11** : Phase 0 terminée et validée. La prochaine tâche est **E0-01**, les contrats d'exécution.
