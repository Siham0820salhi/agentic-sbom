# Liste des modifications

Toutes les modifications apportées après l'audit ([`AUDIT.md`](AUDIT.md)), fichier par
fichier : état antérieur, état actuel, et la raison du changement.

Point de départ : commit `a2eaff3` (l'audit). Quatre commits ont suivi.

Rien n'a été supprimé, aucun résultat expérimental n'a été modifié pour l'embellir, et
aucun outil externe n'a été simulé.

---

## 1. Fichiers créés — code

### `src/agenticsbom/tools/runner.py` *(175 lignes)*

| | |
|---|---|
| **Avant** | N'existait pas. Mais la règle d'architecture restreignant `subprocess` le nommait déjà, et le test contenait `subprocess.run(['syft','--version'])` comme cas autorisé |
| **Après** | La porte unique d'exécution d'outils externes, telle que la conception de l'étape 10 §6.4 la spécifiait |
| **Pourquoi** | Syft et Grype doivent être lancés comme processus. Sans porte unique, l'appel aurait pu apparaître n'importe où |

Garde-fous : liste blanche de deux exécutables, chaque argument validé contre une classe
de caractères excluant tout ce qu'un interpréteur de commandes interpréterait, aucun
shell, délai maximal, sortie bornée, **environnement épuré** (le processus fils ne voit
aucune clé d'API). Un outil absent est une valeur de retour, pas une exception.

### `src/agenticsbom/tools/syft.py` *(179 lignes)*

| | |
|---|---|
| **Avant** | Syft : `NOT_SUPPORTED`. Zéro ligne de code |
| **Après** | Adaptateur complet derrière l'option `--syft`, **désactivée par défaut** |
| **Pourquoi** | Syft est explicitement demandé par le sujet |

Syft donne un **second avis** sur l'inventaire et ne remplace rien : aucune
vulnérabilité ne dépend de lui. Sa sortie est traitée comme une donnée non fiable. Il
n'est **jamais simulé** : absent, il le dit et s'arrête.

### `src/agenticsbom/tools/grype.py` *(223 lignes)*

| | |
|---|---|
| **Avant** | Grype : `NOT_SUPPORTED`. Présent comme valeur d'énumération et comme source déclarée non interrogée |
| **Après** | Troisième source et **référence externe**, derrière `--grype`, désactivée par défaut |
| **Pourquoi** | Demandé par le sujet, et seule façon d'obtenir la référence externe dont l'absence était la limite la plus citée |

Grype analyse le SBOM **que le projet vient de produire**, pas le dossier : les deux
analyses portent alors sur exactement les mêmes composants. Aucun avis n'est supprimé
d'aucun côté, et le rapprochement passe par les identifiants et leurs alias, jamais par
le nom du paquet.

### `src/agenticsbom/services/metrics.py` *(149 lignes)*

| | |
|---|---|
| **Avant** | N'existait pas. Aucun rapport ne distinguait un avis sur une dépendance directe d'un avis sur une transitive |
| **Après** | Répartition par famille, et comptage des vulnérabilités distinctes |
| **Pourquoi** | La question de recherche porte sur les dépendances **transitives**. Un rapport qui ne les distingue pas ne répond pas à la question qu'il pose |

`dependency_graph_observed` distingue « aucun graphe » de « aucun risque transitif » :
une absence de données ne doit pas se lire comme un résultat.

### `evaluation/build_locked_corpus.py` *(153 lignes)*

| | |
|---|---|
| **Avant** | N'existait pas |
| **Après** | Construit un second corpus décrit par `uv.lock`, reproductible |
| **Pourquoi** | Le corpus d'origine ne portait **aucune** dépendance transitive |

Les épingles retirées pour rendre la résolution possible sont consignées dans
`corpus_locked/locking.json`, **jamais en silence**.

---

## 2. Fichiers créés — tests *(+1 180 tests cumulés sur la phase)*

| Fichier | Tests | Ce qu'il verrouille |
|---|---:|---|
| `tests/tools/test_runner.py` | 50 + 1 `live` | Refus d'un exécutable hors liste blanche, refus d'un argument contenant `;` ou `\|`, environnement épuré, échecs rendus en valeur |
| `tests/tools/test_syft.py` | 24 + 1 `live` | Syft absent = résultat, sortie nettoyée, comparaison ne déclarant aucun inventaire juste |
| `tests/tools/test_grype.py` | 25 + 1 `live` | Aucun avis supprimé, aucun rapprochement par nom de paquet, sévérités conservées telles quelles |
| `tests/services/test_metrics.py` | 28 | Aucun avis ne disparaît d'un total, `UNKNOWN` compté du côté du travail |
| `tests/orchestration/test_source_fanout.py` | 3 | Le parallélisme par source distribue bien les sources |
| `tests/reporting/test_cyclonedx_schema.py` | 18 | Conformité au schéma officiel, **et 7 sondes prouvant que le validateur détecte** |

---

## 3. Fichiers modifiés — code

### `src/agenticsbom/cli.py`

| Changement | Pourquoi |
|---|---|
| **Correction de `a2_query_source`** : le nœud lit désormais `payload["source"]` | Il ne le lisait pas. Chaque tâche interrogeait OSV, donc activer `--nvd` interrogeait **OSV deux fois**. Mesuré avant correction |
| Options `--syft` et `--grype` | Brancher les deux outils du sujet, sans les activer par défaut |
| `syft_section()` et `grype_section()` | Produire les comparaisons et les publier dans le rapport |
| `build_report()` publie `by_dependency_type` et `distinct_vulnerabilities` | Répondre à la question transitive, et ne plus compter deux fois la même faille |

### `evaluation/run_evaluation.py`

| Changement | Pourquoi |
|---|---|
| Tableau directes / transitives, avec une colonne « Graph » | Un zéro transitive doit se lire comme une absence de données |
| Tableau avis / vulnérabilités distinctes | 45 % des avis étaient la même faille comptée deux fois |
| Mode `--from-results` | Changer une mise en forme ne doit pas obliger à réinterroger OSV, ce qui ferait bouger des chiffres publiés sans raison |

### `pyproject.toml`

Ajout de `jsonschema` aux dépendances de développement, pour valider le SBOM contre le
schéma officiel.

---

## 4. Fichiers modifiés — données

### `evaluation/results/*.json` *(corpus de référence)*

| | |
|---|---|
| **Avant** | Métriques sans distinction directe/transitive, sans comptage distinct |
| **Après** | Les deux ajoutés, **calculés depuis les données déjà présentes** |
| **Pourquoi** | Enrichir sans rejouer : une relance aurait fait bouger les chiffres publiés au gré des mises à jour d'OSV |

**Les chiffres publiés n'ont pas bougé** : 609 → 123, 80 %. Une assertion le vérifiait
pendant le calcul.

### `evaluation/corpus_locked/` et `evaluation/results_locked/` *(créés)*

Second jeu complet. Le corpus de référence reste la configuration publiée.

---

## 5. Fichiers modifiés — documentation

| Fichier | Avant | Après | Pourquoi |
|---|---|---|---|
| `docs/limitations.md` | Syft et Grype déclarés non implémentés ; §7 disait H2 non testée | Sections 8 bis à 8 quinquies ajoutées ; §7 réécrite avec les deux corpus | Les limites levées doivent sortir du document, et les nouvelles y entrer |
| `FEATURES.md` | Syft et Grype en `NOT_SUPPORTED` | 7 lignes ajoutées ou révisées, chacune avec sa preuve | Un statut `TESTED` exige un test du dépôt |
| `INSTALL.md` | Aucune mention de Syft | Section 6.4 : installation, vérification, lecture de la comparaison | Un lecteur doit pouvoir reproduire |
| `AUDIT.md` | Matrice seule | Section 7 « Suivi après audit » | **La matrice n'a pas été réécrite** : un audit mis à jour au fil des corrections ne prouve plus rien |
| `PIPELINE.md` | N'existait pas | Le parcours de A à Z des cinq agents | Demandé explicitement |
| `modification.md` | N'existait pas | Ce document | Demandé explicitement |

---

## 6. Ce que ces modifications ont révélé

Trois découvertes, qu'aucune n'était cherchée.

**Le corpus aplatissait son propre graphe.** `requirements.txt` y déclarait `urllib3`,
`idna`, `certifi` et `chardet`, qui sont les dépendances de `requests`. Ce n'était donc
pas une limite du code d'analyse. Un vrai résolveur refuse d'ailleurs cet ensemble :
`requests==2.19.0` exige `urllib3<1.24`, alors que le corpus épingle `1.24.1`.

**L'atteignabilité ne traite pas les deux familles de la même façon.** Sur le corpus
verrouillé, elle dépriorise **78 %** des avis sur dépendances directes, mais seulement
**49 %** des avis transitifs — une transitive dont le parent est importé étant remontée
comme potentiellement utilisée. C'est le premier élément de réponse réel à H2.

**45 % des avis étaient des doublons.** OSV rapporte la même faille sous `GHSA-…` et
sous `PYSEC-…`. Les 609 avis du corpus de référence sont **333 vulnérabilités
distinctes**. Les deux comptages sont publiés ; le 609 n'est pas corrigé, il reste exact
pour ce qu'il mesure. Le taux de 80 % n'est pas affecté, les doublons figurant des deux
côtés du rapport.

---

## 7. Ce qui n'a pas été fait, et pourquoi

Conformément au périmètre P2 de la consigne, qui demande de ne pas l'entreprendre :

| Non fait | Raison |
|---|---|
| Appels à un modèle de langage | Hors périmètre, et compromettrait les fonctionnalités exigées |
| Stockage SQLite et file d'attente | Hors périmètre ; les analyses restent des fichiers |
| npm, Debian | Hors périmètre ; le projet reste PyPI |
| Atteignabilité au niveau fonction | Hors périmètre ; `REACHABLE` continue de n'être jamais produit |
| Refonte du dashboard | Hors périmètre |
| Connecteurs GHSA, EPSS, KEV | Non demandés par le sujet. Ce sont eux qui maintiennent tout scan en `COMPLETED_PARTIAL` |

---

## 8. Vérifications exécutées

| Vérification | Résultat |
|---|---|
| Suite complète | **1380 réussis, 1 ignoré** (lien symbolique : droits administrateur) |
| Tests `live` contre les vrais outils | 3 réussis — Syft 1.57.2, Grype 0.122.1 |
| Règles d'architecture | 44 réussies |
| Scans réels | `syft-essai`, `trois-sources` : quatre fichiers produits, conformes |
| Conformité CycloneDX | Tous les documents produits conformes au schéma officiel 1.5 |
| Chiffres publiés | 609 → 123, 80 % : **inchangés** |
