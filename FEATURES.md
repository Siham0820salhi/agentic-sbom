# Fonctionnalités et maturité

Environnement de validation de l'auteur : Windows, Python 3.11.9, pydantic 2.14.4, packaging 26.4, pytest 9.2.0 (**216 tests réussis, exécutés par l'auteur le 2026-12-08**).

**Statuts**
- **TESTED** : implémenté, tests présents dans le dépôt, exécutés et réussis.
- **PARTIALLY_VALIDATED** : implémenté ou vérifié en partie ; la limite est écrite dans la colonne « Limites ».
- **EXPERIMENTAL** : conçu ou rédigé, jamais validé en conditions réelles.
- **NOT_SUPPORTED** : non implémenté. Une conception rédigée n'est pas une implémentation.

**Règles de ce fichier** : un statut TESTED exige un test du dépôt ; chaque ligne porte la date de sa dernière validation ; on met le fichier à jour à chaque évolution importante ; un essai de l'assistant hors dépôt n'est jamais compté comme TESTED.

| Fonctionnalité | Écosystème | Statut | Tests ou preuve | Limites connues | Validée le |
|---|---|---|---|---|---|
| Contrats Pydantic A1 (SBOM : doublons, arêtes, cycles, cohérence parent/enfant, compteurs, qualité) | Tous | TESTED | tests/test_schemas.py | Validation structurelle seulement ; aucun SBOM réel n'a été généré | 2026-12-08 |
| Contrats Pydantic A2 (plages OSV à événements, provenance, EPSS/KEV, contradictions, couverture partielle) | Tous | TESTED | tests/test_schemas.py | Format réel des réponses OSV/NVD non encore confronté aux schémas | 2026-12-08 |
| Contrats Pydantic A3 (états d'atteignabilité, preuves, symboles validés par code) | Tous | TESTED | tests/test_schemas.py | Aucune analyse réelle d'atteignabilité n'existe | 2026-12-08 |
| Contrats Pydantic A4 (priorité justifiée, commandes en liste blanche, validation humaine) | Tous | TESTED | tests/test_schemas.py | `update_type` vérifiable uniquement pour PyPI | 2026-12-08 |
| Comparaison de versions PEP 440, plages OSV ECOSYSTEM | PyPI | TESTED | tests/test_version_matcher.py | Aucune donnée OSV réelle utilisée | 2026-12-08 |
| Cohérence prompts et schémas (formats, exemples) | – | TESTED | tests/test_prompts.py | Ne teste aucun comportement de LLM | 2026-12-08 |
| Validateur structuré des textes A5 (nombres FR/EN, versions, identifiants, unités) | – | PARTIALLY_VALIDATED | tests/test_report_validator.py | Cas synthétiques ; ne vérifie pas le sens des phrases ; mots-nombres seulement signalés | 2026-12-08 |
| Mode sans LLM : textes de gabarit pour A5 | – | PARTIALLY_VALIDATED | tests/test_report_validator.py | 3 sections sur 8 ; de bout en bout impossible tant que les agents n'existent pas | 2026-12-08 |
| Défenses contre l'injection de prompt (niveau contrat) | – | PARTIALLY_VALIDATED | tests/test_schemas.py | Résistance sémantique non testée (nécessite un vrai LLM) | 2026-12-08 |
| Prompts inclus dans le paquet construit (`package-data`) | – | PARTIALLY_VALIDATED | vérifié sur un wheel construit dans l'environnement de l'assistant (Linux) | Non reproduit sous Windows ; les tests de l'auteur lisent le mode éditable | 2026-12-08 |
| Comportements LangGraph vérifiés (Send, réducteurs, fan-out vide, max_concurrency, sous-graphe en boucle, interruption et reprise SQLite, objets Pydantic dans les checkpoints, allow-list du sérialiseur) | – | PARTIALLY_VALIDATED | essai jetable de l'assistant, Linux, hors dépôt (voir docs/step7_langgraph_workflow.md §0) | Non reproduit par l'auteur ; non vérifié sous Windows ni Python 3.11 ; mode strict du sérialiseur non concluant | 2026-12-08 |
| Capacités Streamlit, Plotly, SQLite en mode WAL et AppTest vérifiées | – | PARTIALLY_VALIDATED | essai jetable de l'assistant, Linux, hors dépôt (voir docs/step8_dashboard_design.md §0) | Non reproduit par l'auteur ; non vérifié sous Windows ; clic Plotly et `run_every` non vérifiés | 2026-12-08 |
| Prompts des 5 agents avec un vrai LLM | – | EXPERIMENTAL | aucun | Taux de JSON valide et qualité jamais mesurés | 2026-12-08 |
| Comparaison SemVer (npm), plages SEMVER et GIT, Debian | npm, deb, git | NOT_SUPPORTED | – | Retourne UNDETERMINED, jamais une supposition | 2026-12-08 |
| Agents A1 à A5 opérationnels | – | NOT_SUPPORTED | – | Non implémentés | 2026-12-08 |
| Workflow LangGraph (State, nœuds, routeurs, sous-graphe A3, interruptions, checkpoints) | – | NOT_SUPPORTED | – | Conception rédigée (docs/step7_langgraph_workflow.md), non implémentée | 2026-12-08 |
| Contrats de suivi (RunConfig, RunStatus, TraceEvent, NodeError, HumanDecision, ReviewItem) | – | NOT_SUPPORTED | – | N'existent pas encore dans schemas.py | 2026-12-08 |
| Connecteurs OSV, NVD, GHSA, Grype, EPSS, KEV ; Syft | – | NOT_SUPPORTED | – | Non implémentés | 2026-12-08 |
| Moteur de risque, validateurs de remédiation et d'atteignabilité | – | NOT_SUPPORTED | – | Prévus dans services/ | 2026-12-08 |
| Stockage SQLite (SQLAlchemy) et processus worker | – | NOT_SUPPORTED | – | Esquisse seulement (docs/step8_dashboard_design.md §7.2) | 2026-12-08 |
| Dashboard Streamlit (pages, viewmodels, fixtures) | – | NOT_SUPPORTED | – | Conception rédigée (docs/step8_dashboard_design.md), non implémentée | 2026-12-08 |
| Rapport PDF et exports (JSON, CycloneDX, VEX) | – | NOT_SUPPORTED | – | Conception du rapport prévue à l'étape 9 | 2026-12-08 |
| Protocole d'évaluation (vérité terrain, configurations A, B, C) | – | NOT_SUPPORTED | – | Prévu à l'étape 13 ; aucun projet de test annoté | 2026-12-08 |
