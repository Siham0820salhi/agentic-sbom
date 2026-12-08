# Étape 7 : conception du workflow LangGraph

**Statut : conception uniquement. Rien de ce document n'est implémenté.** Le seul code exécuté est un essai jetable (hors dépôt) qui a vérifié des comportements de l'API, listés au §0.

## 0. Ce qui a été vérifié, et ce qui ne l'a pas été

Essai réalisé dans un environnement Linux, Python 3.12.3, `langgraph 1.2.25`, `langgraph-checkpoint 4.3.2`, `langgraph-checkpoint-sqlite 3.1.3`, `aiosqlite 0.22.1`, `pydantic 2.14.4`, avec les vrais objets `Vulnerability` et `SBOMResult` du projet.

| # | Comportement | Résultat observé |
|---|---|---|
| 1 | Fan-out `Send` par source, réducteurs liste et fusion de dict | OK. Une source qui renvoie un statut typé `RATE_LIMITED` n'arrête pas les autres. |
| 2 | **Piège** : un routeur qui renvoie `[]` (aucun `Send`) | Le nœud de jointure en aval **n'est pas exécuté**. Corrigé en renvoyant explicitement le nom du nœud de jointure quand la liste est vide (vérifié). |
| 3 | `max_concurrency` dans la config | OK : avec 2, pic de 2 tâches parallèles sur 8 ; sans limite, pic de 8. |
| 4 | Boucle proposition → validation → nouvel essai (3 maximum) dans un sous-graphe appelé par un nœud enveloppe, un par vulnérabilité | OK. |
| 5 | `RetryPolicy` et `recursion_limit` | OK : 3 tentatives ; une boucle infinie lève `GraphRecursionError`. |
| 6 | `interrupt()` + `AsyncSqliteSaver`, reprise après « redémarrage » (nouvelle connexion, nouveau graphe) | OK : `next == ('human',)`, reprise avec `Command(resume=...)`. **Le corps du nœud est exécuté deux fois.** |
| 7 | Objets Pydantic dans le State, après aller-retour SQLite | Restitués en objets Pydantic, avec énumérations, tuples et datetimes avec fuseau. |
| 8 | Sérialiseur | Par défaut, des messages « Deserializing unregistered type … will be blocked in a future version » apparaissent (6 lignes dans l'essai). Avec une **allow-list explicite** construite depuis `agenticsbom.schemas` (54 classes) : 0 message. |

**Non vérifié** : Windows et Python 3.11, comportement exact du mode strict du sérialiseur (mon essai ne l'a pas fait bloquer, je ne conclus donc pas), sous-graphe utilisé directement comme nœud avec clés partagées, `step_timeout`, performance sur de gros états, compatibilité des checkpoints après un changement de schéma, idempotence des réducteurs par clé, interruption à l'intérieur d'une tâche `Send` (le design l'évite).

## 1. Principes

1. **Un seul graphe pour tous les modes.** `llm_mode=off` ne crée pas un autre graphe : les nœuds LLM prennent leur repli déterministe.
2. **Les échecs attendus sont des valeurs, pas des exceptions** (`SourceStatus`, `UNKNOWN`, `coverage_partial`).
3. **Les routeurs sont des fonctions pures** (`routing.py`) testables sans LangGraph ni LLM.
4. **Aucun nœud n'a d'outil d'écriture sur le dépôt analysé.** Les sorties vont dans un répertoire séparé.
5. **Aucun secret, aucun client réseau, aucun limiteur de débit dans le State.**
6. **Un échec dans une tâche parallèle ne tue pas les autres** : chaque tâche `Send` est enveloppée.
7. **Les nœuds doivent être idempotents** : après une reprise, un nœud repart du début de sa fonction.
8. **Pas d'interruption à l'intérieur d'un fan-out.** Une seule revue humaine consolidée.
9. **Toute boucle a un compteur et un plafond ;** `recursion_limit` est le filet de sécurité, pas le mécanisme normal.
10. **Une absence de vulnérabilité connue ne conclut jamais que le projet est sûr.**

## 2. State partagé

Un `TypedDict` (`ScanState`) dont les **valeurs** sont les objets Pydantic déjà testés. Les clés alimentées par du parallélisme ont un réducteur ; les autres s'écrasent.

| Zone | Clé | Type | Réducteur |
|---|---|---|---|
| Entrée | `scan_id` | `str` | écrasement |
| Entrée | `target` | `AnalysisTarget` | écrasement |
| Entrée | `run_config` | `RunConfig` *(à créer)* | écrasement |
| Suivi | `run_status` | `RunStatus` *(à créer)* | écrasement |
| Suivi | `errors` | `list[NodeError]` *(à créer)* | concaténation |
| Suivi | `events` | `list[TraceEvent]` *(à créer, sans secret)* | concaténation |
| Suivi | `counters` | `dict[str, int]` (appels API, tokens, cache) | somme par clé |
| A1 | `inventory` | `RepoInventory` *(à créer)* | écrasement |
| A1 | `a1_choices`, `a1_choice_id` | `list[A1Choice]`, `str` | écrasement |
| A1 | `sbom` | `SBOMResult` | écrasement |
| A2 | `source_results` | `dict[source, SourceRawResult]` *(à créer)* | fusion par clé |
| A2 | `availability` | `dict[source, SourceAvailability]` | fusion par clé |
| A2 | `vuln_result` | `VulnerabilityResult` | écrasement |
| A2 | `a2_issues` | `A2Reconciliation` | écrasement |
| A3 | `findings` | `dict[(vuln_id, purl), ReachabilityFinding]` | **fusion par clé** |
| A4 | `remediation_items` | `dict[(vuln_id, purl), RemediationItem]` | **fusion par clé** |
| Revue | `review_queue`, `human_decisions` | `list[ReviewItem]`, `dict` *(à créer)* | écrasement, fusion |
| A5 | `fact_sheet`, `sections`, `report_paths` | `FactSheet`, `dict[str, A5Section]`, `dict` | écrasement, fusion par clé |

**Choix : fusion par clé plutôt que concaténation de listes pour `findings` et `remediation_items`.** Un résultat réécrit deux fois (reprise, nouvel essai) remplace l'ancien au lieu d'être compté deux fois. Ce point est à tester.

**Hors State :** clés API, clients HTTP, limiteurs de débit, connexions SQLite, contenu brut des fichiers du dépôt, textes bruts d'avis (relus à la demande depuis le cache).

## 3. Graphe

```mermaid
flowchart TD
  S([START]) --> a1_detect --> a1_choose --> a1_build --> r1{route_after_a1}
  r1 -->|INSUFFICIENT_DATA ou stop_after a1| finalize
  r1 --> a2_plan
  a2_plan -->|Send par source: OSV, GHSA, Grype| a2_query_source
  a2_plan -->|aucune source activée| a2_merge
  a2_query_source --> a2_merge
  a2_merge -->|Send par lot de CVE: NVD, EPSS, KEV| a2_enrich
  a2_merge -->|aucune CVE| a2_consolidate
  a2_enrich --> a2_consolidate
  a2_consolidate --> a2_reconcile --> r2{route_after_a2}
  r2 -->|aucune vulnérabilité| a5_facts
  r2 -->|stop_after a2| finalize
  r2 -->|vulnérabilités| a3_analyze_vuln
  a3_analyze_vuln -->|Send par vulnérabilité| a3_collect
  a3_collect --> r3{route_after_a3}
  r3 -->|stop_after a3| finalize
  r3 --> a4_plan_vuln
  a4_plan_vuln -->|Send par vulnérabilité| a4_consolidate
  a4_consolidate --> r4{route_after_a4}
  r4 -->|revue nécessaire et mode interactif| human_review
  r4 --> a5_facts
  human_review --> a5_facts
  a5_facts --> a5_narrate --> a5_validate --> r5{route_after_a5}
  r5 -->|échec, moins de 2 essais| a5_narrate
  r5 --> a5_export --> finalize --> E([END])
```

### Sous-graphe A3, un par vulnérabilité (nœud enveloppe)

```mermaid
flowchart TD
  s([START]) --> pkg[package_level: imports, chemin, parent importé] --> q{niveau fonction possible?}
  q -->|non| fin[construire le finding]
  q -->|oui| det[symboles déclarés par l'avis, extraction déterministe] --> val[validate_symbol: existence + lien, par code]
  val --> r{validé ?}
  r -->|oui| call[recherche d'appels AST] --> fin
  r -->|non, llm_mode actif, essai < 3| llm[llm_propose, hypothèses] --> val
  r -->|non, sinon| fin
  fin --> e([END])
```

Le LLM n'intervient que dans la boucle `llm_propose → validate_symbol`, jamais dans la décision de statut.

## 4. Nœuds

| Nœud | Agent | Nature | Écrit |
|---|---|---|---|
| `a1_detect` | A1 | code | `inventory`, `a1_choices` |
| `a1_choose` | A1 | code ; LLM seulement pour départager des options de même rang | `a1_choice_id` |
| `a1_build` | A1 | code (lockfile, manifeste, Syft, qualité) | `sbom` |
| `a2_plan` / `a2_query_source` / `a2_merge` | A2 | code (connecteurs) | `source_results`, `availability` |
| `a2_enrich` | A2 | code (NVD par CVE, EPSS, KEV) | `source_results`, `availability` |
| `a2_consolidate` | A2 | code (normalisation, déduplication, `version_matcher`) | `vuln_result` |
| `a2_reconcile` | A2 | LLM optionnel, sinon divergences brutes | `a2_issues` |
| `a3_analyze_vuln` | A3 | sous-graphe, code + boucle LLM bornée | `findings` |
| `a3_collect` | A3 | code (alimente `review_queue`) | `review_queue` |
| `a4_plan_vuln` | A4 | code construit les options ; LLM s'il reste 2 options valides ou plus | `remediation_items` |
| `a4_consolidate` | A4 | code (regroupe par paquet, moteur de risque) | `remediation_items`, `review_queue` |
| `human_review` | – | interruption | `human_decisions` |
| `a5_facts` | A5 | code (tous les chiffres) | `fact_sheet` |
| `a5_narrate` / `a5_validate` | A5 | LLM ou gabarit / code | `sections` |
| `a5_export` | A5 | code (PDF, JSON, CycloneDX) | `report_paths` |
| `finalize` | – | code (statut final, écriture en base) | `run_status` |

## 5. Arêtes conditionnelles

| Routeur | Après | Condition | Destination |
|---|---|---|---|
| `route_after_a1` | A1 | SBOM `INSUFFICIENT_DATA` | `finalize` avec `STOPPED_INSUFFICIENT_DATA` et erreur explicite |
| | | SBOM `PARTIAL` | continue ; la qualité est transmise à A2 |
| | | `stop_after == "a1"` | `finalize` |
| `route_after_a2` | A2 | aucune vulnérabilité | `a5_facts`, **sans conclure « sûr »** (`no_vulnerability_found_is_conclusive` décide du texte) |
| | | source indisponible | continue ; la couverture partielle est portée par `availability` |
| | | versions inconnues | marquées `UNVERIFIED` avec `missing_info` ; une recherche de complément déterministe est tentée au plus 2 fois |
| | | `stop_after == "a2"` | `finalize` |
| `route_after_a3` | A3 | REACHABLE | transmis à A4 avec preuves et priorité |
| | | NOT_DEMONSTRATED | conservé avec preuves et limites, transmis à A4 |
| | | UNKNOWN | analyse complémentaire déjà faite dans le sous-graphe (3 essais), puis ajouté à `review_queue` |
| `route_after_a4` | A4 | `requires_human_validation` et mode interactif | `human_review` |
| | | option compatible | recommandée |
| | | option avec risque de compatibilité | option suivante dans l'ordre du code ; sinon `MANUAL_REVIEW` ou `NO_FIX_AVAILABLE` |
| `route_after_a5` | A5 | validation des faits échouée | nouvel essai (2 maximum), puis gabarit |

## 6. Parallélisme

| Fan-out | Par | Condition | Remarque |
|---|---|---|---|
| Étape 1 de A2 | source (OSV, GHSA, Grype) | toujours | OSV utilise `querybatch` : une requête pour plusieurs paquets, pas un `Send` par paquet |
| Étape 2 de A2 | lot de CVE (NVD, EPSS, KEV) | après l'étape 1 | NVD **dépend** des alias CVE d'OSV, d'où deux étapes ; KEV est un seul téléchargement |
| A3 | vulnérabilité | si vulnérabilités | un nœud enveloppe appelle le sous-graphe |
| A4 | vulnérabilité | si vulnérabilités | regroupement par paquet en code, après |

Règles : `max_concurrency` limite les tâches du graphe ; un **limiteur de débit global par API** (jeton + sémaphore), placé dans la couche `tools/`, limite les appels réels. Les deux sont nécessaires. Tout routeur qui peut renvoyer une liste vide **renvoie le nom du nœud de jointure** (piège vérifié). Les appels LLM ont leur propre sémaphore et un budget compté dans `counters`.

## 7. Boucles et limites

| Boucle | Plafond | À l'épuisement |
|---|---|---|
| Symboles A3 (proposition, validation) | 3 essais | `UNKNOWN` au niveau fonction, limites écrites |
| Récupération de versions manquantes A2 | 2 tours | versions laissées inconnues |
| Sortie LLM invalide (tous agents) | 2 réessais | repli déterministe |
| Narration A5 | 2 essais | gabarit |
| Retry HTTP (429, 5xx, timeout) | dans `tools/`, avec `Retry-After` et backoff exponentiel | source marquée `RATE_LIMITED` ou `UNAVAILABLE` |
| Garde-fou global | `recursion_limit` | `GraphRecursionError`, run `FAILED` avec résultats partiels |

**Décision :** les retries réseau vivent **uniquement** dans la couche `tools/`, pas dans `RetryPolicy` de LangGraph, pour ne pas empiler deux niveaux de tentatives. `RetryPolicy` fonctionne (vérifié) mais n'est pas utilisé.

## 8. Revue humaine

- **MVP : un seul nœud `human_review`**, avant A5, qui regroupe les éléments à revoir (A3 `UNKNOWN` prioritaires, A4 `requires_human_validation`).
- Charge utile de l'interruption : identifiants et résumés courts, jamais de secret.
- Réponse : `HumanDecision` par élément *(à créer)* : `ACKNOWLEDGED`, `APPROVED`, `REJECTED`, plus une note.
- **Une décision humaine ne change jamais un statut d'atteignabilité** (aucune preuve de code n'est produite). Elle fixe un statut de revue.
- **Mode non interactif** (`interactive=False`) : pas d'interruption ; les éléments restent `PENDING_HUMAN_REVIEW` dans le rapport. C'est obligatoire pour l'évaluation et les tests.
- `human_review` ne fait rien d'autre que calculer avant `interrupt()` (le corps est exécuté deux fois).
- Amélioration : approbation d'une résolution contrôlée de dépendances (A1).

## 9. Checkpoints et persistance

- `AsyncSqliteSaver`, fichier **séparé** de la base applicative SQLAlchemy (`output/checkpoints.db`). `thread_id = scan_id`.
- Sérialiseur : `JsonPlusSerializer(allowed_msgpack_modules=...)` avec une liste **générée** à partir des classes de `agenticsbom.schemas` (vérifié : 0 message d'avertissement).
- Test à prévoir : aucun avertissement « unregistered type » dans un run complet.
- Un checkpoint écrit avant un changement de schéma peut devenir illisible : un scan interrompu n'est pas repris après une mise à jour du code (non vérifié ; à documenter).
- Dépendances à ajouter à `pyproject.toml` à l'implémentation : `langgraph`, `langgraph-checkpoint-sqlite`, avec versions fixées.

## 10. Gestion des erreurs

| Catégorie | Exemple | Traitement |
|---|---|---|
| Attendue | source 429, SBOM partiel, symbole non validé | valeur typée dans le State, le flux continue |
| Transitoire | timeout réseau | retry dans `tools/`, puis statut de source |
| Inattendue dans une tâche parallèle | exception dans une analyse A3 | l'enveloppe la capte : finding `UNKNOWN` avec limite « erreur d'analyse » et `NodeError` ; les autres tâches continuent |
| Inattendue dans un nœud séquentiel | bug | propagée ; le checkpoint permet de relancer à partir du dernier pas réussi |
| LLM indisponible ou budget épuisé | quota gratuit atteint | repli déterministe, événement enregistré |

`RunStatus` : `RUNNING`, `WAITING_HUMAN`, `COMPLETED`, `COMPLETED_PARTIAL`, `STOPPED_INSUFFICIENT_DATA`, `FAILED`. `finalize` calcule `COMPLETED_PARTIAL` par une règle déterministe : une source en échec, un SBOM non `COMPLETE`, une erreur de nœud, ou un `UNKNOWN` dû à une erreur.

## 11. Modes et configurations d'évaluation

`RunConfig` : `llm_mode` (`off`, `cloud`, `local`), `interactive`, `enable_function_level`, `enabled_sources`, `max_concurrency`, `llm_budget`, `stop_after`.

| Besoin | Réalisation |
|---|---|
| Configuration A (Grype seul) | script de référence hors graphe, qui appelle l'outil Grype directement |
| Configuration B | graphe, `llm_mode=off` |
| Configuration C | graphe, `llm_mode=cloud` ou `local` |
| Détection : Grype seul contre Agent 2 | graphe avec `stop_after="a2"` |

## 12. Sécurité dans le graphe

- Liste d'outils explicite par nœud ; aucun nœud n'écrit dans le dépôt ni n'exécute de commande produite par un LLM.
- Les textes d'avis, README et diffs sont des données non fiables, passés au LLM encadrés par `<untrusted_data>` ; seul un sous-ensemble minimal part vers un LLM cloud.
- Les sorties LLM passent par Pydantic, puis par les contrôles croisés, avant d'entrer dans le State.
- Le State ne contient ni clé API ni contenu brut du dépôt.

## 13. Disposition du code (à créer dans les étapes suivantes)

```
src/agenticsbom/
├── orchestration/  state.py · routing.py (fonctions pures) · graph.py · a3_subgraph.py · config.py
├── agents/         a1_*.py … a5_*.py (nœuds ; appellent tools/ et services/)
├── tools/          osv.py · nvd.py · ghsa.py · grype.py · syft.py · epss_kev.py · ratelimit.py · llm_client.py
└── storage/        modèles SQLAlchemy, checkpointer
```

## 14. Stratégie de tests du graphe

1. Tests unitaires des routeurs (fonctions pures, sans LangGraph).
2. Tests de graphe avec **outils factices et LLM factice** : chemin sans LLM, source en échec, SBOM insuffisant, zéro vulnérabilité, fan-out vide.
3. Test de reprise : interruption puis reprise avec une nouvelle connexion.
4. Test d'idempotence : réexécuter un nœud ne double pas les résultats (fusion par clé).
5. Test d'invariant : aucun nœud n'écrit dans le dépôt analysé ; aucun secret dans les événements ni dans le State.
6. Test du sérialiseur : aucun avertissement de type non enregistré.

## 15. MVP et améliorations

| MVP | Améliorations |
|---|---|
| Graphe complet avec modes `llm_mode=off` et `cloud` | `local` (Ollama) |
| Fan-out par source, par CVE, par vulnérabilité | Combinaison avancée et optimisation des lots |
| Boucle A3 bornée | Niveau fonction hors Python |
| `human_review` unique, mode non interactif | Approbation de la résolution contrôlée (A1) |
| Checkpoints SQLite et reprise | Comparaison d'historique entre scans |

## 16. Difficultés et risques de cette étape

- **Piège du fan-out vide** : vérifié et traité, mais tout nouveau routeur peut le réintroduire. D'où le test dédié.
- **Reprise et effets de bord** : un nœud repart du début après une interruption. Un nœud qui appelle une API payante ou écrit avant `interrupt()` répéterait l'action.
- **Sérialisation** : le comportement strict du sérialiseur n'est pas vérifié ; l'allow-list évite les avertissements mais doit être regénérée à chaque nouveau modèle.
- **Checkpoints et évolution du schéma** : un scan interrompu peut devenir irrécupérable après une modification du code.
- **Quotas gratuits** : les appels LLM peuvent s'épuiser en cours de run ; le repli déterministe est donc le chemin normal sous contrainte, pas une exception.
- **Données manquantes** : peu d'avis OSV pour PyPI nomment un symbole vulnérable (hypothèse non vérifiée sur de vraies données). Beaucoup de résultats seront `UNKNOWN` au niveau fonction.
- **Parallélisme** : le gain réel n'est pas mesuré ; il dépendra des limites des API.
- **Faux négatifs** : l'analyse statique rate les appels dynamiques et la réflexion ; `NOT_DEMONSTRATED` ne prouve rien.
- **Nouveaux contrats non testés** : `RunConfig`, `NodeError`, `TraceEvent`, `RepoInventory`, `SourceRawResult`, `HumanDecision`, `ReviewItem` n'existent pas encore.
- **Prompt injection** : défendue au niveau des contrats ; sa résistance sémantique reste non testée avec un vrai LLM.

## 17. Statuts à ajouter à `FEATURES.md`

| Fonctionnalité | Statut |
|---|---|
| Conception du workflow LangGraph (ce document) | conception, non implémentée |
| Comportements LangGraph vérifiés (essai jetable, Linux) | PARTIALLY_VALIDATED (non vérifiés sous Windows) |
| Graphe, nœuds, routeurs, sous-graphe A3, revue humaine | NOT_SUPPORTED (non implémentés) |
