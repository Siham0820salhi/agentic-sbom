# Rapport d'audit — conformité à la consigne

Audit réalisé le 2026-12-11, **avant toute modification du code**, conformément à la
phase 1 du cahier des charges (`writing-block.md` §3).

Méthode : chaque ligne est appuyée sur une **preuve vérifiable** — fichier et ligne,
fonction, test, ou artefact produit. Une documentation, une interface ou un test unitaire
isolé n'a **jamais** été compté comme preuve d'intégration : la question posée à chaque
fois est « ce code s'exécute-t-il réellement pendant un scan ? ».

Environnement : Windows, Python 3.11.9, LangGraph 1.3.2, Pydantic 2.14.4, Streamlit
1.52.1, ReportLab 4.4.4.

---

## 1. Matrice de conformité

| Exigence du professeur | Code réel | Tests | Documentation | Statut | Action nécessaire |
|---|---|---|---|---|---|
| **Générateur-SBOM** | `cli.py:73-101` (`a1_detect`, `a1_choose`, `a1_build`) → `tools/lockfiles.py`, `tools/python_imports.py`, `services/sbom_builder.py` | `tests/services/test_sbom.py` (33) | `docs/guide_technique.md` §4.3, rapport ch. 5.1 | **Implémenté, exécuté, testé** | Brancher Syft en source d'inventaire complémentaire |
| **Vérificateur-CVE** | `cli.py:103-241` (`a2_plan` → `a2_reconcile`) → `tools/osv.py`, `tools/nvd.py`, `services/version_matcher.py`, `services/cvss.py` | `tests/tools` (87) | guide §4.4, rapport ch. 5.2 | **Implémenté, exécuté, testé** | Corriger l'anomalie §3.1 ; ajouter Grype comme 3ᵉ source |
| **Évaluateur-Atteignabilité** | `cli.py:242-247` (`a3_analyze_vuln`) → `services/reachability.py` | `tests/services/test_reachability.py` (23) | guide §4.3, rapport ch. 5.3 | **Implémenté, exécuté, testé** | Aucune — niveau paquet assumé et documenté |
| **Planificateur-Mise-à-Jour** | `cli.py:252-255` (`a4_plan_vuln`) → `services/remediation.py`, 8 règles `R1`–`R8` | `tests/services/test_remediation.py` (23) | guide §4.3, rapport ch. 5.4 | **Implémenté, exécuté, testé** | Aucune |
| **OSV.dev** | `tools/osv.py` (240 l.), appelé en `cli.py:112` | `tests/tools/test_osv.py` (37) + **609 avis réels** sur 4 projets | README, rapport ch. 5.2 | **Implémenté, exécuté de bout en bout** | Aucune |
| **NVD** | `tools/nvd.py` (173 l.), appelé en `cli.py:158` (`a2_enrich`) | `tests/tools/test_nvd.py` (19) + scan réel `output/scans/nvd-test/` | README, `limitations.md` §1 | **Implémenté, optionnel** (`--nvd`), **non utilisé dans l'évaluation publiée** | Aucune ; la limite est documentée |
| **Syft** | **Absent du code.** Seules des mentions : `runtime/ports.py:79` (docstring du port `ToolRunner`), `cli.py:9` | Le test d'architecture contient `subprocess.run(['syft','--version'])` comme **cas autorisé**, pas comme intégration | `limitations.md` §8, `FEATURES.md` | **NON SUPPORTÉ** | **Intégration à réaliser** (phase 2) |
| **Grype** | **Absent du code.** `GRYPE` existe comme valeur d'énumération (`schemas.py:75`) et comme source déclarée non interrogée (`cli.py:232`, `cli.py:379`) | Aucun | `limitations.md` §1 et §8 | **NON SUPPORTÉ** | **Intégration à réaliser** (phase 3) |
| **CycloneDX** | `reporting/cyclonedx.py` (176 l.) : `bomFormat`, `specVersion` 1.5, `metadata`, `components`, `dependencies`, `vulnerabilities`, `serialNumber` déterministe | `tests/reporting/test_cyclonedx.py` (14) + **7 documents produits** dans `output/scans/*/sbom.cdx.json` | rapport ch. 9.2 | **Implémenté et exporté**, mais **jamais validé contre le schéma officiel** | Valider avec le schéma 1.5 (phase 4) |
| **Dépendances transitives** | Mécanisme présent : `services/sbom_builder.py:32` (`_depths`), arêtes parent/enfant, `dependency_type`, `depth`, chemins de dépendance dans `services/reachability.py` | Testé sur `uv.lock` et `poetry.lock` | `limitations.md` §7 | **Implémenté et testé, mais JAMAIS EXERCÉ** : les 4 projets du corpus sont en `requirements.txt` → **0 transitive analysée** | **Priorité la plus haute** (phase 1) |

---

## 2. Réponses aux douze questions de contrôle (§8)

| # | Question | Réponse appuyée |
|---|---|---|
| 1 | Les agents sont-ils de vrais traitements Python ou des nœuds factices ? | **De vrais traitements.** `RealNodes` (`cli.py:73-330`) implémente les 18 nœuds en appelant les services réels. Les nœuds factices (`tests/fake_nodes.py`) n'existent que pour les tests d'orchestration. |
| 2 | Les agents LLM sont-ils réellement exécutés ? | **Non, aucun.** `a5_narrate` (`cli.py:290`) n'utilise que `fallback_section()` et marque `generated_by="TEMPLATE"`. Le paquet `tools/llm/` **n'existe pas**. Les 5 invites sont présentes dans `prompts/` et testées contre les schémas seulement. |
| 3 | Le SBOM est-il réellement généré ? | **Oui.** `sbom_builder.build()` est appelé à chaque scan ; 7 scans dans `output/scans/` le prouvent. |
| 4 | CycloneDX est-il réellement exporté ? | **Oui.** `sbom.cdx.json` est produit par 6 des 7 scans. |
| 5 | NVD est-il optionnel ou par défaut ? | **Optionnel.** `cli.py:414` : `sources = ["OSV", "NVD"] if use_nvd else ["OSV"]`. L'évaluation publiée n'utilise **que** OSV. |
| 6 | Syft est-il intégré ? | **Non.** Aucune ligne de code. |
| 7 | Grype est-il intégré ? | **Non.** Présent comme énumération et comme source explicitement déclarée non interrogée. |
| 8 | Le dashboard fonctionne-t-il ? | **Oui.** 7 pages ; 27 tests `AppTest` exécutent réellement l'application (`tests/dashboard/test_app.py`). |
| 9 | Le PDF est-il produit ? | **Oui.** `reporting/pdf_report.py` ; les 7 scans ont un `rapport.pdf` ; 33 tests relisent le document produit. |
| 10 | Le stockage SQLite est-il implémenté ? | **Non.** Le paquet `storage/` n'existe pas. Les analyses sont des fichiers. |
| 11 | Combien de projets réellement exécutés ? | **4** (`bigapp`, `cleanproj`, `dataproc`, `webapp`), plus 3 scans de mise au point. |
| 12 | Combien de tests réussissent ? | **1232 collectés, 1231 réussis, 1 ignoré.** Motif de l'ignoré : *« creating a symbolic link requires developer mode or admin rights »* (`tests/security/test_paths.py:176`). |

---

## 3. Contradictions et anomalies relevées

### 3.1 Anomalie de code — le parallélisme par source ne distribue rien

`plan_source_queries` (`orchestration/routing.py:217`) crée **une tâche par source
activée**. Mais `a2_query_source` (`cli.py:106`) **ne lit jamais son `payload`** : il
interroge OSV en dur et renvoie systématiquement `{"source_results": {"OSV": ...}}`.

Conséquence attendue lorsque `--nvd` est actif : deux tâches sont créées, **toutes deux
interrogent OSV**, et le réducteur `merge_by_key` les fusionne sous la même clé. Le
travail supplémentaire n'est donc pas visible dans les résultats, mais il est payé en
appels réseau.

Indice concordant dans les artefacts : `output/scans/sans-nvd/` compte `api_calls: 5`,
`output/scans/nvd-test/` compte `api_calls: 8` sur le **même projet** (`cleanproj`).

**Statut : à confirmer par la mesure avant correction.** Je n'ai pas exécuté la sonde qui
l'aurait établi ; la lecture du code suffit à motiver la vérification, pas à conclure.
C'est la première chose à mesurer en phase 3, puisque c'est précisément ce nœud qui devra
accueillir Grype.

### 3.2 Règles d'architecture écrites pour des fichiers absents

Le test d'architecture déclare des portes vers `tools/runner.py`, `security/archive.py`,
`storage/` et `tools/llm/`, qui **n'existent pas**. Ce n'est pas une erreur : la règle
interdit alors l'effet de bord **partout**. Mais la documentation présentait ces chemins
comme des faits — corrigé le 2026-12-11 dans le rapport (tableau 3.1).

À noter pour la suite : **`tools/runner.py` est déjà la porte déclarée pour `subprocess`**,
et le test contient `subprocess.run(['syft','--version'])` comme cas autorisé. L'accueil
de Syft et Grype était prévu par l'architecture.

### 3.3 Contradictions documentaires — déjà corrigées

Relevées et traitées avant cet audit, mentionnées ici pour la traçabilité :

- `limitations.md` annonçait « une seule source : OSV » alors que NVD est implémentée ;
  il listait le dashboard, le PDF et le worker comme non implémentés ;
- le rapport affirmait un tableau de « portes uniques » dont deux lignes nommaient des
  fichiers inexistants, et comptait treize couches au lieu de quatorze ;
- les comptages de tests étaient figés à 1088 ;
- le rapport qualifiait H2 de « soutenue plus faiblement » alors qu'elle **n'est pas
  testée** par ce corpus.

**Aucune contradiction documentaire ouverte n'a été trouvée lors de cet audit.**

---

## 4. Écarts restants à la consigne, par gravité

| Rang | Écart | Pourquoi c'est grave | Phase |
|---|---|---|---|
| 1 | **0 dépendance transitive analysée** | La consigne porte explicitement sur le risque des dépendances **transitives**. Le mécanisme existe mais n'a jamais rencontré de graphe : le corpus est entièrement en `requirements.txt`. L'hypothèse H2 n'est pas testée. | 1 |
| 2 | **Syft non intégré** | Outil explicitement demandé. L'architecture lui réserve déjà sa porte. | 2 |
| 3 | **Grype non intégré** | Outil explicitement demandé, et seule façon d'obtenir la référence externe dont l'absence est la limite la plus citée du travail. | 3 |
| 4 | **CycloneDX non validé** | Le document est produit et cohérent, mais « JSON valide » n'est pas « conforme au schéma 1.5 ». | 4 |
| 5 | Anomalie §3.1 | Appels réseau inutiles ; surtout, c'est le nœud qui devra accueillir Grype. | 3 |

Hors périmètre volontaire (consigne §11, P2) : LLM, SQLite et file d'attente, npm et
Debian, atteignabilité au niveau fonction, refonte du dashboard.

---

## 5. Ce que l'audit confirme comme acquis

À ne pas réécrire, conformément à la consigne §2 :

- les **quatre agents demandés** existent, s'exécutent et sont testés ; le cinquième
  (restitution) est un rôle complémentaire, pas un remplacement ;
- **OSV** est exercé de bout en bout sur 609 avis réels ; **NVD** fonctionne en option ;
- **CycloneDX 1.5** est exporté à chaque scan ;
- l'atteignabilité est au **niveau paquet**, `REACHABLE` n'est jamais produit, et cette
  limite est tenue partout dans le code comme dans les documents ;
- les résultats d'évaluation sont **vérifiés** et conformes à la consigne §9 :

| Projet | Composants | Alertes initiales | Restantes |
|---|---:|---:|---:|
| bigapp | 20 | 352 | 87 |
| cleanproj (témoin) | 1 | 4 | 4 |
| dataproc | 5 | 176 | 22 |
| webapp | 6 | 77 | 10 |
| **Total** | **32** | **609** | **123** |

486 alertes dépriorisées, soit **80 %**. Recalculé depuis les quatre fichiers JSON
d'origine, non depuis la documentation. Le projet témoin à 0 % confirme que la méthode
ne réduit pas aveuglément.

---

## 6. Décision

L'audit ne demande **aucune réécriture**. Les quatre agents, les deux sources intégrées,
l'export CycloneDX et la chaîne de restitution sont en place et éprouvés.

Les quatre écarts restants sont **additifs** : ils se branchent sur une architecture qui
les avait prévus. L'ordre retenu place les dépendances transitives en premier, parce
qu'elles sont le sujet et non l'outillage.

---

## 7. Suivi après audit — évolutions et vérifications

> **Périmètre de lecture :** les sections 1 à 6 décrivent l'état du projet lors de l'audit initial du 11 décembre 2026, avant les modifications. Les statuts et les lacunes qui y figurent ne doivent donc pas être interprétés comme une description complète de l'implémentation actuelle. Cette section retrace les corrections et évolutions postérieures.

### 7.1. Traitement des cinq points identifiés

| Point initial | Évolution constatée | État |
|---|---|---|
| Dépendances transitives insuffisamment évaluées | Corpus complémentaire avec fichiers de verrouillage et analyse des dépendances transitives. Ajout du mode `all_variants` pour conserver les variantes de résolution et leurs relations conditionnelles. | Traité, avec limites explicites |
| Intégration de Syft | Ajout de `tools/syft.py`, du runner et du nœud `A1_SYFT`. Option CLI `--syft`. Inventaire complémentaire comparé au SBOM principal ; les composants supplémentaires peuvent alimenter l'analyse OSV. | Intégré, optionnel |
| Intégration de Grype | Ajout de `tools/grype.py`. Grype analyse le SBOM CycloneDX produit par AgenticSBOM. Les détections sont intégrées sans supprimer les avis existants. Option CLI `--grype`. | Intégré, optionnel |
| Validation du format CycloneDX | Ajout de tests dédiés à la validation contre les schémas CycloneDX 1.5. | Tests dédiés présents |
| Anomalie du fan-out des sources A2 | Correction de `a2_query_source` afin que chaque tâche interroge la source indiquée dans son payload, au lieu d'interroger systématiquement OSV. Ajout de tests du graphe complet. | Corrigé |

### 7.2. Syft : inventaire complémentaire

L'intégration est visible dans :

- `src/agenticsbom/tools/syft.py` : exécution de Syft, lecture de sa sortie JSON CycloneDX, nettoyage des données et comparaison des composants ;
- `src/agenticsbom/cli.py` : nœud `a1_syft`, branchement dans le graphe et option `--syft` ;
- `tests/tools/test_syft.py` et `tests/orchestration/test_a1_syft.py` : tests du module et de son intégration.

Syft est utilisé comme **second avis sur l'inventaire**. Il ne remplace pas le générateur SBOM du projet. Les différences entre les deux inventaires sont conservées et présentées comme des écarts à examiner, sans supposer qu'un outil a nécessairement raison.

L'activation de Syft reste facultative. Son absence est représentée explicitement dans le résultat du scan.

### 7.3. Grype : comparaison indépendante des vulnérabilités

L'intégration est visible dans :

- `src/agenticsbom/tools/grype.py` : exécution, lecture du rapport JSON et extraction des détections ;
- `src/agenticsbom/cli.py` : exécution pendant A2, intégration des résultats et construction de la section Grype du rapport ;
- `tests/tools/test_grype.py` : tests du module.

Grype reçoit le SBOM CycloneDX produit par AgenticSBOM, et non directement le répertoire du projet. Cette approche permet de comparer les résultats sur un inventaire commun.

Les avis trouvés par un seul outil ne sont pas supprimés. Le rapprochement s'appuie sur les identifiants et leurs alias, et non sur une simple correspondance de noms de paquets.

La comparaison ne constitue pas une preuve de confirmation indépendante : les sources de vulnérabilités peuvent partager des données. Grype reste une option activée avec `--grype`.

### 7.4. Dépendances transitives et résolutions conditionnelles

Le traitement est implémenté dans `src/agenticsbom/services/sbom_builder.py`.

Le mode `selected` permet de construire un inventaire associé à une résolution sélectionnée. Le mode `all_variants` conserve les différentes variantes de paquets et leurs relations conditionnelles.

Dans ce second mode :

- les variantes de résolution sont préservées ;
- les relations conditionnelles sont représentées par des `ConditionalEdge` ;
- une relation ambiguë n'est pas inventée lorsqu'une dépendance correspond à plusieurs variantes ;
- les types de dépendances restent `UNKNOWN` lorsque l'environnement n'a pas été sélectionné ;
- les relations conditionnelles ne sont pas transformées en graphe inconditionnel ;
- la qualité du SBOM est volontairement forcée à `PARTIAL`.

Cette dernière règle est importante : conserver toutes les variantes ne signifie pas connaître avec certitude le graphe de dépendances correspondant à un environnement précis.

Les résultats du corpus verrouillé restent distincts des résultats du corpus initial. Ils ne doivent pas être fusionnés en une seule mesure de performance.

### 7.5. Correction du fan-out des sources A2

Le problème initial venait du fait que `a2_query_source` ne respectait pas correctement la source transmise par le routeur. Plusieurs tâches pouvaient donc interroger OSV alors qu'elles correspondaient à des sources différentes.

La correction est présente dans `src/agenticsbom/cli.py`, dans la fonction `a2_query_source`.

Le test `tests/orchestration/test_source_fanout.py` vérifie le comportement du fan-out au niveau de l'orchestration, et pas uniquement celui d'une fonction isolée.

Cette correction est importante pour la fiabilité des résultats : activer plusieurs sources doit réellement déclencher les traitements correspondant à chacune d'elles.

### 7.6. Validation CycloneDX

Le projet possède désormais un test dédié :

`tests/reporting/test_cyclonedx_schema.py`

Ce test complète les tests fonctionnels de génération présents dans `tests/reporting/test_cyclonedx.py`.

La validation contre le schéma officiel CycloneDX 1.5 renforce la vérification de conformité des documents produits. Elle ne doit cependant pas être confondue avec une validation de l'exhaustivité de l'inventaire ou de la justesse des vulnérabilités détectées.

### 7.7. Résultats historiques à ne pas confondre

Deux évaluations doivent rester séparées :

| Mesure | Corpus initial | Corpus verrouillé |
|---|---:|---:|
| Avis enregistrés | 609 | 679 |
| Avis restant à examiner | 123 | 185 |
| Avis dépriorisés | 486 | 494 |
| Taux de dépriorisation | 80 % | 73 % |
| Dépendances transitives | Non représentées dans cette évaluation | Présentes |

Le corpus verrouillé contient 557 avis associés aux dépendances directes et 122 associés aux dépendances transitives. Parmi eux, 123 avis directs et 62 avis transitifs restent à examiner.

Ces chiffres proviennent de campagnes d'évaluation distinctes. Ils ne constituent pas un benchmark unique et ne doivent pas être présentés comme les résultats d'un même scan.

Les résultats publiés dans les fichiers `evaluation/results/RESULTS.md` et `evaluation/results_locked/RESULTS.md` sont des résultats historiques. Ils ne démontrent pas, à eux seuls, que Syft et Grype ont été activés pendant ces campagnes.

### 7.8. État des tests au 25 décembre 2026

Deux exécutions distinctes ont été réalisées.

**Exécution complète du projet :**
- **1 497 tests réussis** ;
- **1 test ignoré** ;
- **3 tests désélectionnés** ;
- durée : **100,70 secondes**.

**Exécution ciblée des intégrations et corrections :**

Résultat :
- **79 tests réussis** ;
- **2 tests désélectionnés** ;
- durée : **9,33 secondes**.

Les tests dédiés aux intégrations et corrections sont présents dans le dépôt :

- `tests/tools/test_syft.py`
- `tests/tools/test_grype.py`
- `tests/orchestration/test_a1_syft.py`
- `tests/orchestration/test_source_fanout.py`
- `tests/reporting/test_cyclonedx_schema.py`

Ces deux résultats correspondent à des campagnes distinctes. Les tests ciblés peuvent également être inclus dans l'exécution complète : leurs nombres ne doivent donc pas être additionnés.

Le nombre total de tests de l'exécution complète ne doit pas être confondu avec les **1 232 tests collectés lors de l'audit initial**.

### 7.9. Limites qui restent à expliciter

Les évolutions précédentes ne signifient pas que toutes les limites du projet ont disparu.

Restent notamment à distinguer :

- **Sources de vulnérabilités :** GHSA, EPSS et KEV ne sont pas systématiquement interrogés dans les évaluations historiques mentionnées.
- **LLM :** les agents ne doivent pas être présentés comme des agents LLM exécutés si le traitement correspondant repose sur des règles déterministes ou des modèles de texte de secours.
- **Persistance :** les tests d'intégration utilisant SQLite ne prouvent pas que le CLI de production utilise un checkpointer SQLite.
- **Reachability :** l'analyse reste au niveau des paquets. `NOT_DEMONSTRATED` ne signifie pas qu'une vulnérabilité est sans risque, et `REACHABLE` ne doit pas être revendiqué sans preuve au niveau du code vulnérable.
- **Évaluation :** les corpus ne disposent pas d'une vérité terrain complète permettant de mesurer précisément les faux positifs et les faux négatifs.
- **Comparaison d'outils :** les résultats Syft et Grype sont des comparaisons complémentaires, pas une preuve automatique de supériorité d'un outil.

### 7.10. Conclusion du suivi

Les cinq points identifiés dans l'audit initial ont fait l'objet d'évolutions concrètes dans le code ou les tests : prise en charge des dépendances transitives, intégration optionnelle de Syft, intégration optionnelle de Grype, correction du fan-out des sources et validation du format CycloneDX.

L'audit initial conserve sa valeur comme photographie de l'état du projet au 11 décembre 2026. Les évolutions ultérieures doivent être lues dans cette section, sans réécrire rétroactivement les constats historiques.

Le projet dispose ainsi d'une couverture fonctionnelle plus large, mais ses limites doivent rester visibles dans les rapports et dans la présentation des résultats.