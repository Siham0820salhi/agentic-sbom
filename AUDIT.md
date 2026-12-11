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

## 7. Suivi après audit

Cette matrice est un **constat daté**. Elle n'est pas réécrite au fil des corrections :
un audit qu'on met à jour ne prouve plus rien. Les écarts traités depuis sont donc
consignés ici, avec leur preuve.

| Date | Écart | Ce qui a été fait | Preuve |
|---|---|---|---|
| 2026-12-11 | **Rang 1 — 0 dépendance transitive analysée** | Second corpus `evaluation/corpus_locked`, décrit par `uv.lock`, avec graphe réel jusqu'à la profondeur 4. Le corpus de référence et ses chiffres publiés sont inchangés. | `evaluation/results_locked/RESULTS.md` ; `services/metrics.py` et ses 20 tests. Résultat : l'atteignabilité dépriorise les directes à 78 % et les transitives à 49 % |
| 2026-12-11 | **Rang 2 — Syft non intégré** | `tools/runner.py` (porte d'exécution d'outils externes, prévue par l'architecture depuis l'étape 10) et `tools/syft.py` ; option `--syft`, désactivée par défaut | `tests/tools/test_runner.py` (50 tests), `tests/tools/test_syft.py` (24 tests), 2 tests `live` contre Syft 1.57.2, scan réel `output/scans/syft-essai/` : **18 composants sur 18 confirmés** |

| 2026-12-11 | **Rang 3 — Grype non intégré** | `tools/grype.py` ; option `--grype`, désactivée par défaut. Grype analyse le SBOM produit par le projet, pas le dossier, de sorte que les deux analyses portent sur les mêmes composants | `tests/tools/test_grype.py` (25 tests + 1 `live`), scan réel `output/scans/trois-sources/` : 87 avis chez nous, 50 chez Grype, **1 de chaque côté seulement** |
| 2026-12-11 | **Rang 5 — anomalie §3.1** | **Confirmée par la mesure**, puis corrigée. `a2_query_source` ne lisait pas son `payload` : avec `--nvd`, OSV était interrogée deux fois | `tests/orchestration/test_source_fanout.py` : 3 tests exécutant le graphe complet, écrits **avant** le correctif et rouges à ce moment-là |

### Découvert en traitant le rang 3

Brancher Grype a mis au jour un défaut de comptage que personne n'avait vu : **45 % des
609 avis du corpus de référence sont la même faille rapportée deux fois**, une fois sous
`GHSA-…` et une fois sous `PYSEC-…`. Il y a **333 vulnérabilités distinctes** derrière
les 609 avis.

Les deux comptages sont désormais publiés. Le chiffre de 609 n'est pas corrigé : il
reste exact pour ce qu'il mesure, des enregistrements d'avis. Le taux de dépriorisation
de 80 % n'est pas affecté, les doublons figurant des deux côtés du rapport.

| 2026-12-11 | **Rang 4 — CycloneDX jamais validé** | Validation contre les trois schémas officiels 1.5, versés au dépôt pour rester hors ligne | `tests/reporting/test_cyclonedx_schema.py` (18 tests). **Tous les documents produits sont conformes**, et 7 sondes prouvent que le validateur détecte un défaut avant que cette conformité soit invoquée |

**Les cinq écarts de la matrice sont traités.** Restent les limites assumées et
documentées : GHSA, EPSS et KEV non interrogées, aucun modèle de langage, pas de
stockage persistant, et un corpus construit pour l'exercice sans vérité terrain.
