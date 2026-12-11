# Étape 11 : backlog technique

**Statut : planification uniquement.** Aucun module n'est créé par cette étape. Les tailles sont des **repères non mesurés**, à recalibrer après les premiers modules.

## 1. Conventions

| Taille | Repère de travail effectif (code, tests, correction après exécution chez l'auteur) |
|---|---|
| S | environ 1,5 h |
| M | environ 3,5 h |
| L | environ 7,5 h |
| XL | environ 14 h |

| Priorité | Sens |
|---|---|
| **P0** | nécessaire à un pipeline de bout en bout mesuré : A1 à A4 au niveau paquet, graphe, ligne de commande, évaluation, documentation de base |
| **P1** | restitution et enrichissement : stockage, worker, dashboard, rapport PDF, NVD, EPSS, KEV, référence Grype |
| **P2** | approfondissements : niveau fonction, LLM, GHSA, Syft, reprise après interruption |
| **P3** | avancé : npm, archives, pages avancées, boucle LLM de symboles, sensibilité |

**Précision sur le périmètre P0** : le pipeline P0 s'arrête après A4 et écrit ses résultats en JSON. L'agent 5 (faits, rédaction, rapport PDF) est en P1 ; le graphe le contient dès le départ, avec des nœuds factices.

**Définition de terminé, commune à toutes les tâches** :
1. Les tests du module sont écrits et **verts chez l'auteur** (Windows, Python 3.11).
2. `pytest` global et le test d'architecture restent verts.
3. `FEATURES.md` est mis à jour avec la date ; rien n'est `TESTED` sans test du dépôt.
4. Tout ce qui touche au réseau a des tests sur **réponses enregistrées** plus un test `live` exécuté une fois par l'auteur.
5. Les données non fiables passent par les portes de `security/` ; aucun secret dans l'état, les journaux ou les exports.

## 2. Totaux (calculés par script)

| Priorité | Tâches | Effort estimé |
|---|---|---|
| P0 | 48 | 198.5 h |
| P1 | 33 | 153.5 h |
| P2 | 11 | 53.0 h |
| P3 | 8 | 44.0 h |
| **Total** | **100** | **449.0 h** |

| Épopée | Tâches | P0 | Effort total |
|---|---|---|---|
| E0 Fondations : contrats d'exécution, configuration, sécurité | 7 | 6 | 20.5 h |
| E1 Infrastructure des outils : HTTP, limiteur, cache, processus, LLM | 5 | 3 | 19.5 h |
| E2 Agent 1 : SBOM | 11 | 6 | 36.5 h |
| E3 Agent 2 : vulnérabilités | 10 | 5 | 47.0 h |
| E4 Agent 3 : atteignabilité | 8 | 5 | 46.5 h |
| E5 Agent 4 : remédiation et risque | 7 | 5 | 28.5 h |
| E6 Orchestration LangGraph | 8 | 6 | 36.0 h |
| E7 Stockage, worker, ligne de commande | 7 | 2 | 38.5 h |
| E8 Couche partagée insights | 3 | 0 | 8.5 h |
| E9 Dashboard Streamlit | 13 | 0 | 61.5 h |
| E10 Rapport PDF | 8 | 0 | 44.0 h |
| E11 Évaluation | 6 | 4 | 29.0 h |
| E12 Documentation et livraison | 7 | 6 | 33.0 h |

**Chemin critique P0** (chaîne de dépendances la plus longue en effort, tâches P0 seulement) : E0-03 → E1-01 → E1-02 → E3-01 → E3-02 → E3-03 → E5-02 → E5-04 → E5-05 → E7-02 → E11-05 → E12-05, soit environ **60.5 h** en séquence. Aucune tâche P0 ne dépend d'une tâche de priorité inférieure (vérifié par le script).

**À comparer à votre temps réel** : l'effort total P0 ci-dessus est à mettre en regard des heures dont vous disposez avant la livraison. C'est l'objet de l'étape 12.

## 3. Ordre de travail recommandé : le squelette qui marche d'abord

Construire **d'abord le graphe complet avec des faux**, puis remplacer chaque faux par le vrai module. On détecte ainsi tôt les erreurs de câblage, et on dispose en permanence d'un système qui s'exécute.

1. `E0-01`, `E0-02`, `E0-03` : contrats d'exécution, ports, configuration.
2. `E6-01` à `E6-06` : état, routeurs, graphe, sérialiseur, erreurs, **test d'intégration avec faux, `llm_mode=off`**.
3. `E1-01`, `E1-02`, `E1-05` : HTTP, limiteur, cache, enregistrement de réponses réelles.
4. `E2-*` (A1) puis `E11-01`, `E11-02` : corpus et vérité terrain **avant** A3.
5. `E3-*` (A2), puis `E4-*` (A3), puis `E5-*` (A4) : chaque faux est remplacé par le vrai module.
6. `E7-01`, `E7-02` : résultats JSON et commande `scan`.
7. `E11-03`, `E11-05` : mesure sur le corpus.
8. P1 : stockage et worker, `E8`, `E9`, `E10`, en commençant par les fixtures `E7-06` qui permettent de construire dashboard et rapport sans scan réel.
9. `E12-*` en continu, rapport académique en fin.

## 4. Décisions ouvertes qui bloquent des tâches

| # | Décision | Bloque | Proposition |
|---|---|---|---|
| D1 | Export CycloneDX : bibliothèque ou JSON écrit à la main avec validation de schéma | E2-07 | tester les deux sur un cas avant de choisir |
| D2 | Retries HTTP : code maison dans `tools/http.py` ou bibliothèque tierce | E1-01 | code maison limité, sans dépendance supplémentaire |
| D3 | Lecture du `.env` : `python-dotenv` ou lecture manuelle | E0-03 | lecture manuelle si 15 lignes suffisent |
| D4 | Calcul CVSS : bibliothèque `cvss` (v3.1 vérifié, v4 non) ou calcul manuel | E3-02 | bibliothèque pour v3.x ; v4 traité à part |
| D5 | Fournisseur LLM gratuit et ses quotas | E1-04 (P2) | à choisir après le cœur |
| D6 | Contenu de la table d'alias des noms d'import | E4-02 | liste initiale courte, extensible, vérifiée sur le corpus |
| D7 | Relecture des deux échantillons OSV enregistrés | E1-05, E3-01 | à joindre pour vérification de leur fidélité (dates et tableaux) |

## 5. Backlog par épopée

### E0 · Fondations : contrats d'exécution, configuration, sécurité  *(conception : étapes 7, 10)*

| ID | Tâche | Dépend de | Taille | Prio | Preuve d'achèvement |
|---|---|---|---|---|---|
| E0-01 | runtime/contracts.py : RunConfig, RunStatus (+QUEUED, CANCELLED), NodeError, TraceEvent, RepoInventory, SourceRawResult, HumanDecision, ReviewItem | – | M | P0 | **fait le 2026-12-11** : 72 tests, un par contrat et par règle. L'ajout à l'allow-list du sérialiseur reste à faire avec E6-04 |
| E0-02 | runtime/ports.py : 7 interfaces et Toolbox, plus un faux de test par port | E0-01 | S | P0 | **fait le 2026-12-11** : 48 tests ; `tests/fakes.py` fournit un faux par port et `fake_toolbox()` ; test d'architecture vert |
| E0-03 | config.py : Settings, SecretStr, chemins et limites configurables | – | S | P0 | **fait le 2026-12-11** : la valeur d'un secret n'apparaît ni dans `repr`, ni dans `str`, ni dans l'export JSON, ni dans `describe()` ; chemins par défaut `<dépôt>\output` et `%LOCALAPPDATA%\agenticsbom\cache`, déplaçables par variable d'environnement |
| E0-04 | security/untrusted.py et secrets.py : nettoyage, masquage | E0-03 | S | P0 | **fait le 2026-12-11** : 91 tests (49 + 42) ; corpus hostile (NUL, U+202E et les 12 contrôles bidirectionnels, largeur nulle, BOM, contrôles C0) ; clés factices masquées dans les journaux, les URL et les messages d'exception ; un test d'architecture interdit désormais tout caractère invisible dans nos propres sources |
| E0-05 | security/paths.py et uploads.py | E0-03 | M | P0 | **fait le 2026-12-11** : 101 tests (54 + 47). Cas Windows couverts : UNC et `\\?\`, noms réservés (`CON`, `NUL`, `COM1`...), points et espaces finaux, préfixe trompeur (`projects-evil`), comparaison insensible à la casse, **jonction réelle créée par le test** (lien symbolique ignoré faute de droits). Fichier hors liste blanche refusé, et contenu JSON/TOML vérifié avant toute lecture par un agent |
| E0-06 | pyproject : extras au fil de l'eau ; scripts PowerShell ; squelette du README | – | S | P0 | **fait le 2026-12-11** : `scripts\setup.ps1` installe et vérifie de bout en bout (673 tests verts) ; marqueurs `live` et `slow` enregistrés et vérifiés ; `run_scan.ps1` et `run_dashboard.ps1` existent et disent honnêtement ce qui manque ; README complet ; 30 tests de cohérence du paquet |
| E0-07 | security/archive.py et corpus hostile | E0-05 | L | P3 | zip-slip, bombe, lien symbolique refusés |

### E1 · Infrastructure des outils : HTTP, limiteur, cache, processus, LLM  *(conception : étapes 7, 10)*

| ID | Tâche | Dépend de | Taille | Prio | Preuve d'achèvement |
|---|---|---|---|---|---|
| E1-01 | tools/http.py : délais, retries avec backoff, 429 et Retry-After, taille maximale, pas de redirection hors hôte | E0-03 | M | P0 | **fait** : tools/http.py, 31 tests sur transport simulé (429 et Retry-After, backoff, taille max, redirection hors hôte refusée, mode hors ligne) |
| E1-02 | tools/ratelimit.py (limiteur global par API) et tools/cache.py (cache disque) | E1-01 | M | P0 | limite respectée sous concurrence ; le cache rejoue sans réseau |
| E1-03 | tools/runner.py : liste blanche d'exécutables, environnement épuré, délai, sortie bornée | E0-03, E0-04 | M | P1 | tests avec faux exécutables |
| E1-04 | tools/llm/ : client, chaîne de repli, budget, cache, validation JSON | E0-02, E1-01, E1-02 | L | P2 | faux fournisseur ; JSON invalide : 2 réessais puis repli |
| E1-05 | script d'enregistrement de réponses réelles ; fixtures OSV et NVD versionnées | E1-01 | S | P0 | fixtures relues ; marqueur live pour les tests réseau |

### E2 · Agent 1 : SBOM  *(conception : étapes 2, 7)*

| ID | Tâche | Dépend de | Taille | Prio | Preuve d'achèvement |
|---|---|---|---|---|---|
| E2-01 | lockfiles : requirements.txt (versions épinglées) | E0-05 | S | P0 | **fait** : requirements.txt, versions épinglées distinguées des contraintes |
| E2-02 | lockfiles : uv.lock avec arêtes | E0-05 | M | P0 | **fait** : uv.lock avec arêtes et profondeurs, vérifié sur un verrou réel |
| E2-03 | lockfiles : poetry.lock | E0-05 | M | P1 | **fait** : poetry.lock (la distinction direct/transitif reste inconnue sans pyproject) |
| E2-04 | lockfiles : Pipfile.lock | E0-05 | S | P2 | idem |
| E2-05 | mode manifeste seul (pyproject) : versions inconnues conservées | E0-05 | M | P0 | **fait** : pyproject.toml, aucune dépendance transitive inventée |
| E2-06 | construction du graphe et rapport de qualité : SBOMResult | E2-01, E2-02, E2-05 | M | P0 | **fait** : SBOMResult complet, qualité calculée (COMPLETE exige preuve) |
| E2-07 | export CycloneDX (bibliothèque ou JSON manuel, à décider) et validation de schéma | E2-06 | M | P0 | **fait** : reporting/cyclonedx.py, CycloneDX 1.5 avec graphe de dépendances et états VEX, déterministe, 14 tests. Écrit à la main (décision D1 tranchée) |
| E2-08 | sélection déterministe des fichiers (A1Choice, rangs) et nœud a1_sbom | E2-06, E0-02 | M | P0 | **partiel** : sélection déterministe du meilleur fichier (best_file) ; les objets A1Choice ne sont pas construits |
| E2-09 | adaptateur Syft (repli sans verrou) | E1-03, E2-06 | M | P2 | sortie validée par Pydantic |
| E2-10 | verrous npm | E2-06 | L | P3 | graphe npm correct |
| E2-11 | arbitrage LLM de l'agent 1 | E1-04, E2-08 | S | P3 | choix limité aux rangs optimaux |

### E3 · Agent 2 : vulnérabilités  *(conception : étapes 2, 7)*

| ID | Tâche | Dépend de | Taille | Prio | Preuve d'achèvement |
|---|---|---|---|---|---|
| E3-01 | osv.py : querybatch, détail, analyse vers les contrats (plages à événements, alias, vecteurs de sévérité) | E1-01, E1-02, E1-05 | L | P0 | **fait** : osv.py, querybatch paginé + détail, 257 avis réels traités ; fixtures enregistrées non versionnées (D7 ouverte) |
| E3-02 | scores CVSS calculés depuis les vecteurs (v3.x ; v4 à vérifier) | E3-01 | S | P0 | **fait** : services/cvss.py, v3.0 et v3.1 depuis le vecteur, 5 références publiées ; **v4.0 renvoie None** |
| E3-03 | services/vulnerability_verifier.py : normalisation, dédoublonnage, provenance, version_check | E3-01, E3-02 | L | P0 | **partiel** : normalisation, alias et version_check dans osv.parse ; pas de dédoublonnage multi-sources (une seule source) |
| E3-04 | nvd.py : recherche par CVE, limiteur, statut des correspondances CPE | E1-02, E3-03 | L | P1 | **fait le 2026-12-11** : tools/nvd.py, 19 tests. Interrogation par CVE, notation CVSS du NIST, correspondances CPE avec leur statut, débit respecté (5 req/30 s sans clé) et plafond d'avis. Un échec n'arrête pas les autres. Nécessitait la réécriture des alias CVE par `a2_merge` |
| E3-05 | ghsa.py | E1-02, E3-03 | M | P2 | provenance conservée |
| E3-06 | grype.py : lecture de la sortie JSON | E1-03 | M | P1 | utilisable comme référence de l'évaluation |
| E3-07 | epss.py et kev.py | E1-02 | M | P1 | donnée absente distincte de « non listée » |
| E3-08 | nœud a2 : fan-out en deux étapes, disponibilité des sources, couverture partielle | E3-03, E0-02 | L | P0 | **fait** : nœud a2 avec fan-out et disponibilité par source ; enrichissements marqués SKIPPED |
| E3-09 | réconciliation LLM des divergences | E1-04, E3-08 | S | P2 | identifiants vérifiés contre l'entrée |
| E3-10 | tests de dégradation : source en échec, 429, zéro vulnérabilité conclusive ou non | E3-08 | M | P0 | les cas du §3 de l'étape 8 sont couverts |

### E4 · Agent 3 : atteignabilité  *(conception : étapes 2, 7, 10 (§6.4))*

| ID | Tâche | Dépend de | Taille | Prio | Preuve d'achèvement |
|---|---|---|---|---|---|
| E4-01 | python_imports.py : extraction AST des imports (alias, relatifs, conditionnels) | E0-05 | M | P0 | **fait** : python_imports.py, AST, imports relatifs exclus, .venv ignoré |
| E4-02 | correspondance nom de paquet et nom d'import : table d'alias et normalisation | E4-01 | M | P0 | **fait** : services/names.py, table d'alias + convention **marquée comme telle** |
| E4-03 | chemins de dépendance et scope à partir du graphe A1 | E2-06 | M | P0 | **fait** : chemins de dépendance depuis le graphe A1 |
| E4-04 | services/reachability_validator.py et constructeur de findings au niveau paquet | E4-01, E4-02, E4-03, E0-01, E11-02 | L | P0 | **fait** : services/reachability.py, 4 statuts ; **REACHABLE jamais produit** au niveau paquet |
| E4-05 | nœud a3 : enveloppe Send par vulnérabilité, isolement des erreurs | E4-04, E0-02 | M | P0 | **fait** : nœud a3 enveloppé, une analyse qui plante donne UNKNOWN sans arrêter les autres |
| E4-06 | lecture facultative des métadonnées de site-packages sans exécution | E4-02 | M | P2 | aucun code du projet analysé n'est exécuté |
| E4-07 | niveau fonction : symboles déclarés, existence par AST, recherche d'appels | E4-04 | XL | P2 | symbole validé seulement avec les deux vérifications techniques |
| E4-08 | boucle LLM de symboles (sous-graphe, 3 essais) | E4-07, E1-04 | L | P3 | hypothèses rejetées conservées avec leur raison |

### E5 · Agent 4 : remédiation et risque  *(conception : étapes 2, 7)*

| ID | Tâche | Dépend de | Taille | Prio | Preuve d'achèvement |
|---|---|---|---|---|---|
| E5-01 | services/risk_engine.py : règles ordinales, registre de descriptions françaises | E0-01 | L | P0 | **fait** : 8 règles ordinales, chaque item porte sa règle et ses entrées |
| E5-02 | constructeur d'options : versions corrigées, contraintes, type de mise à jour, correctif vérifié | E3-03, E2-06 | L | P0 | **fait** : plus petite version corrigée confirmée par version_matcher |
| E5-03 | constructeur de commandes et tests recommandés | E5-02 | S | P0 | **fait** : commandes proposées, liste blanche vérifiée par le contrat |
| E5-04 | services/remediation_validator.py | E5-02 | M | P0 | **partiel** : cohérences vérifiées par le contrat RemediationItem ; pas de module de validation séparé |
| E5-05 | nœud a4 et consolidation par paquet | E5-01, E5-03, E5-04, E4-05 | M | P0 | **fait** : nœud a4 et quick wins |
| E5-06 | choix LLM d'une option | E1-04, E5-05 | S | P3 | choix limité aux options du code |
| E5-07 | analyse de sensibilité des règles | E5-01 | M | P3 | effet des changements documenté |

### E6 · Orchestration LangGraph  *(conception : étape 7)*

| ID | Tâche | Dépend de | Taille | Prio | Preuve d'achèvement |
|---|---|---|---|---|---|
| E6-01 | orchestration/state.py et réducteurs par clé | E0-01 | M | P0 | **fait le 2026-12-11** : 50 tests. Réécrire un résultat ne le double pas (vérifié sur `findings` et `remediation_items`), les réducteurs ne modifient pas leurs entrées, la table `REDUCED_KEYS` et les annotations ne peuvent plus diverger. `state.py` n'importe pas LangGraph : les réducteurs sont des fonctions pures |
| E6-02 | orchestration/routing.py : routeurs purs, piège du fan-out vide | E6-01 | M | P0 | **fait le 2026-12-11** : 57 tests. Le piège du fan-out vide est rendu **structurellement impossible** : un plan `FanOut` ne peut pas exister sans nommer son nœud de jointure, et `dispatch()` renvoie ce nom quand il n'y a rien à envoyer. Un test paramétré parcourt les 4 planificateurs et les 5 routeurs ; un test d'inventaire échoue si un planificateur ajouté plus tard n'est pas couvert |
| E6-03 | orchestration/graph.py : nœuds, Send, max_concurrency, plafonds, avec nœuds factices d'abord | E6-02, E0-02 | L | P0 | **fait le 2026-12-11** : 31 tests. Le graphe s'exécute de bout en bout avec `tests/fake_nodes.py` (23 exécutions de nœuds, statut `COMPLETED`). `langgraph==1.3.2` et `langgraph-checkpoint-sqlite==3.2.0` fixés dans `pyproject.toml` et vérifiés par un test. Contrainte découverte au câblage : un nœud atteint par `Send` ne reçoit que sa charge utile, les planificateurs construisent donc des tâches autonomes |
| E6-04 | orchestration/serde.py : allow-list générée et test d'avertissement | E6-01 | S | P0 | **fait le 2026-12-11** : 23 tests. Allow-list générée (71 types : 54 de `schemas`, 17 de `runtime.contracts`). Deux tests encadrent la preuve : le sérialiseur par défaut **émet** bien des avertissements « unregistered type », le nôtre n'en émet **aucun**. Découverte mesurée : en mode strict sans allow-list, un contrat revient en `dict` silencieusement, ce qui est pire qu'une erreur |
| E6-05 | enveloppe safe_node, NodeError, calcul du statut final | E6-03 | M | P0 | **fait le 2026-12-11** : 39 tests. Règle `COMPLETED_PARTIAL` testée sur ses quatre motifs (source en échec, SBOM non COMPLETE, erreur de nœud, `UNKNOWN` dû à une erreur) et sur leur cumul. Preuve dans le vrai graphe : une analyse sur trois plante, les deux autres finissent, la plantée devient `UNKNOWN` avec sa limite, le rapport est produit |
| E6-06 | test d'intégration du graphe complet avec outils et LLM factices (llm_mode=off) | E6-03, E6-05 | L | P0 | **fait le 2026-12-11** : 23 tests. Une table `STATUS_COVERAGE` associe chaque `RunStatus` à son scénario, et un test échoue si un statut n'y figure pas. Couverts : QUEUED, RUNNING (observé en flux), WAITING_HUMAN (`interrupt()` réel, reprise par `Command(resume=...)`), COMPLETED, COMPLETED_PARTIAL, STOPPED_INSUFFICIENT_DATA, FAILED, CANCELLED. Vérifié aussi : aucun appel LLM en `llm_mode=off`, repli sur gabarit quand la réponse est inutilisable, rejeu sans doublon, aucun secret dans l'état, aucune écriture hors du checkpoint, aucun avertissement journalisé |
| E6-07 | checkpointer, human_review, reprise après redémarrage | E6-03, E7-05 | L | P2 | reprise avec nouvelle connexion ; corps du nœud idempotent |
| E6-08 | stop_after et modes de RunConfig | E6-03 | S | P1 | arrêt propre après A1, A2, A3 ou A4 |

### E7 · Stockage, worker, ligne de commande  *(conception : étapes 8, 10)*

| ID | Tâche | Dépend de | Taille | Prio | Preuve d'achèvement |
|---|---|---|---|---|---|
| E7-01 | écriture provisoire des résultats en JSON par scan (avant SQLite) | E6-06 | S | P0 | **fait** : export JSON par scan, revalidable par les contrats |
| E7-02 | cli.py : commande scan et ses options, avec câblage de la Toolbox réelle | E7-01, E2-08, E3-08, E5-05 | M | P0 | **fait** : `agenticsbom scan`, point d'entrée déclaré, exécuté sur 3 projets |
| E7-03 | storage : modèles, WAL, délai de verrou, schema_version | E0-01 | L | P1 | lecture concurrente sans erreur de verrou |
| E7-04 | storage : repositories (écriture) et queries (lecture, revalidation, état incompatible) | E7-03 | L | P1 | un scan à schéma périmé donne l'état incompatible, sans plantage |
| E7-05 | worker : run, resume, battement de cœur, ScanService (Windows) | E7-04, E6-03 | L | P1 | **partiellement fait le 2026-12-11** : `worker/service.py` lance un scan en sous-processus depuis le tableau de bord, 41 tests. Restent la reprise, le battement de cœur et la file d'attente : le scan est aujourd'hui **synchrone** |
| E7-06 | générateur de fixtures de scans synthétiques pour tous les états | E7-04 | L | P1 | un scénario par état |
| E7-07 | worker/wiring.py : Toolbox réelle | E7-05 | M | P1 | exécution réelle sur un projet de démonstration |

### E8 · Couche partagée insights  *(conception : étapes 8, 10)*

| ID | Tâche | Dépend de | Taille | Prio | Preuve d'achèvement |
|---|---|---|---|---|---|
| E8-01 | insights : sévérité, KPI, quick wins | – | M | P1 | KPI recalculés indépendamment dans les tests |
| E8-02 | insights : libellés anglais et français, test de couverture des énumérations | – | S | P1 | chaque membre d'énumération a un libellé dans les deux langues |
| E8-03 | insights : mise en page du graphe en couches | E2-06 | M | P1 | fonction pure testée |

### E9 · Dashboard Streamlit  *(conception : étape 8)*

| ID | Tâche | Dépend de | Taille | Prio | Preuve d'achèvement |
|---|---|---|---|---|---|
| E9-01 | dashboard : squelette, navigation, état, bandeaux, badges | E8-02, E7-04 | M | P1 | les 9 états du §4 s'affichent |
| E9-02 | page Scans et formulaire validé | E9-01, E7-05, E0-05 | M | P1 | **fait le 2026-12-11** : page « Analyser un projet » ; chemin introuvable et identifiant dangereux (`..`, séparateurs, trop long) refusés **avant** tout lancement, vérifié par `AppTest` |
| E9-03 | page Overview | E9-01, E8-01 | M | P1 | KPI égaux au recalcul indépendant |
| E9-04 | page SBOM and Coverage | E9-01 | M | P1 | statut et limites affichés |
| E9-05 | page Vulnerabilities : tableau et détail | E9-01 | L | P1 | tous les scores et la provenance visibles |
| E9-06 | page Reachability | E9-01 | M | P1 | niveau d'analyse toujours affiché |
| E9-07 | page Dependency Graph (Plotly) | E9-01, E8-03 | L | P1 | sélection possible sans clic ; légende sans vert |
| E9-08 | page Remediation | E9-01 | M | P1 | commandes en copie seule |
| E9-09 | page Reports and Exports | E9-01, E10-06 | M | P1 | **partiellement fait le 2026-12-11** : les 4 artefacts se téléchargent depuis la barre latérale, et un PDF manquant se demande au moteur. Le SHA-256 n'est pas encore affiché à l'écran |
| E9-10 | page Audit Trail | E9-01 | M | P1 | événements et compteurs affichés |
| E9-11 | page Review | E9-01, E6-07 | M | P2 | décisions écrites en base |
| E9-12 | suite AppTest des critères d'acceptation A à H | E9-03, E9-04, E9-05, E9-06, E9-08, E9-10 | L | P1 | **partiellement fait le 2026-12-11** : 27 tests `AppTest` exécutent l'application — chaque page, les bandeaux de statut, le dossier vide, le fichier illisible, le formulaire et ses refus. Le balayage exhaustif des mots interdits sur tous les états reste à écrire |
| E9-13 | pages avancées : Compare Scans, Evaluation, Settings | E9-12 | L | P3 | selon l'étape 8 |

### E10 · Rapport PDF  *(conception : étape 9)*

| ID | Tâche | Dépend de | Taille | Prio | Preuve d'achèvement |
|---|---|---|---|---|---|
| E10-01 | gabarits supplémentaires et lexique de formulations rassurantes dans le validateur | E8-02 | M | P1 | tests sur les nouvelles règles |
| E10-02 | reporting : primitives, safe_text, corpus hostile | E0-04 | M | P1 | **fait le 2026-12-11** : `reporting/primitives.py` est le seul constructeur de paragraphes, règle vérifiée par le test d'architecture ; 13 tests, dont l'image locale, le lien sortant, la balise non fermée et le faux statut rassurant |
| E10-03 | reporting : ReportModel et constructeurs de sections | E7-04, E8-01, E10-01 | L | P1 | chiffres égaux aux contrats |
| E10-04 | rendu ReportLab : signets, Page x sur y, bande de couverture partielle, déterminisme | E10-02, E10-03 | L | P1 | **fait le 2026-12-11** : `reporting/pdf_report.py` ; 33 tests relisent le PDF produit ; deux générations donnent deux fichiers identiques octet pour octet ; bandeau partiel vérifié sur **chaque** page |
| E10-05 | histogrammes natifs | E10-04 | M | P1 | **fait le 2026-12-11** : barres dessinées en tableau, valeur écrite en texte au bout de chaque barre, aucune teinte verte |
| E10-06 | nœuds a5 (faits, rédaction, validation, export) et enregistrement des artefacts | E10-04, E6-03 | L | P1 | rapport complet sans LLM |
| E10-07 | résumé exécutif par LLM avec repli sur gabarit | E1-04, E10-06 | M | P2 | sortie inventant un chiffre rejetée |
| E10-08 | diagramme de chemins, sommaire imprimé, signature détachée | E10-04 | L | P3 | selon l'étape 9 |

### E11 · Évaluation  *(conception : étape 13)*

| ID | Tâche | Dépend de | Taille | Prio | Preuve d'achèvement |
|---|---|---|---|---|---|
| E11-01 | corpus de projets de test avec verrous réels | E2-02 | L | P0 | **partiel** : 4 projets construits pour l'exercice (1 à 20 dépendances, dont un témoin), pas 6 à 8 projets réels annotés |
| E11-02 | vérité terrain : détection vérifiée sur sources officielles, atteignabilité par construction, gelée avant E4-04 | E11-01 | M | P0 | fichier versionné, écrit avant l'exécution du pipeline |
| E11-03 | exécuteur d'évaluation et métriques : alertes avant et après, rappel sur les composants utilisés, part d'UNKNOWN, temps, appels | E6-06, E11-02 | L | P0 | **fait** : evaluation/run_evaluation.py, tableaux A contre B |
| E11-04 | référence : Grype seul sur le corpus | E3-06, E11-01 | M | P1 | résultats comparables au pipeline |
| E11-05 | exécution complète du vrai pipeline sur le corpus, tableaux, figures, analyse des échecs | E11-03, E7-02 | M | P0 | **fait** : exécution complète sur le corpus, evaluation/results/RESULTS.md |
| E11-06 | tests d'injection de prompt avec un vrai LLM | E1-04 | M | P2 | résultats consignés, y compris les échecs |

### E12 · Documentation et livraison  *(conception : étapes 10, 14)*

| ID | Tâche | Dépend de | Taille | Prio | Preuve d'achèvement |
|---|---|---|---|---|---|
| E12-01 | README complet | – | M | P0 | **fait** : README complet, installation, usage, résultats et limites |
| E12-02 | architecture.md, threat_model.md, limitations.md | – | M | P0 | **fait** : docs/architecture.md, docs/threat_model.md et docs/limitations.md écrits |
| E12-03 | registre des décisions d'architecture (ADR 001 à 012) | – | S | P1 | chaque ADR a un statut |
| E12-04 | FEATURES.md tenu à jour en continu | – | S | P0 | **fait** : FEATURES.md tenu à jour, chaque ligne avec sa preuve et ses limites |
| E12-05 | rapport académique | E11-05 | XL | P0 | structure du sujet respectée ; limites assumées |
| E12-06 | diaporama, script de démonstration, questions du jury (étape 14) | – | L | P0 | répétition complète réalisée |
| E12-07 | gel de version, étiquette Git, archive | – | S | P0 | suite complète verte sur la machine de l'auteur |

## 6. Risques du backlog

- **Les tailles ne sont pas mesurées.** Elles seront recalibrées après `E0-*` et `E6-*`.
- **Chaque partie « live » exige un aller-retour avec vous** (réseau réel, Windows) : je ne peux pas atteindre OSV ni NVD depuis mon environnement.
- **Les conceptions n'ont jamais été confrontées à des données réelles** (format OSV, symboles disponibles, noms d'import) : des ajustements de contrats sont probables, avec réexécution des 259 tests.
- **Dépendances en cascade** : A3 ne démarre vraiment qu'après la vérité terrain `E11-02` ; le rapport et le dashboard attendent le stockage ou les fixtures.
- **Le périmètre P1 est large** : dashboard et rapport représentent une grande part de l'effort total et ne sont pas nécessaires à l'évaluation.

## 7. Statuts à ajouter à `FEATURES.md`

Aucun : ce document ne crée aucune fonctionnalité. Chaque ligne de `FEATURES.md` passera de `NOT_SUPPORTED` à un autre statut **seulement** lorsque la tâche correspondante sera terminée au sens de la définition de terminé.
