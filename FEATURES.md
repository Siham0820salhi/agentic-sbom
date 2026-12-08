# Fonctionnalités et maturité

Dernière validation : 2026-12-08 · Environnement de validation : Python 3.12.3, pydantic 2.14.4, packaging 26.3, pytest 9.2.0 (à reconfirmer sous Python 3.11 / Windows avec `python -m pytest`).

Statuts : **TESTED** (implémenté, tests exécutés et réussis) · **PARTIALLY_VALIDATED** · **EXPERIMENTAL** · **NOT_SUPPORTED** (non implémenté).

| Fonctionnalité | Écosystème | Statut | Tests | Limites connues |
|---|---|---|---|---|
| Contrats Pydantic A1 (SBOM : doublons, arêtes, cycles, cohérence parent/enfant, compteurs, qualité) | Tous | TESTED | tests/test_schemas.py | Validation structurelle seulement ; aucun SBOM réel n'a été généré |
| Contrats Pydantic A2 (plages OSV à événements, provenance, EPSS/KEV, contradictions, couverture partielle) | Tous | TESTED | tests/test_schemas.py | Format réel des réponses OSV/NVD non encore confronté aux schémas |
| Contrats Pydantic A3 (états d'atteignabilité, preuves, symboles validés par code) | Tous | TESTED | tests/test_schemas.py | Aucune analyse réelle d'atteignabilité n'existe |
| Contrats Pydantic A4 (priorité justifiée, commandes en liste blanche, validation humaine) | Tous | TESTED | tests/test_schemas.py | `update_type` vérifiable uniquement pour PyPI |
| Comparaison de versions PEP 440, plages OSV ECOSYSTEM | PyPI | TESTED | tests/test_version_matcher.py | Aucune donnée OSV réelle utilisée |
| Comparaison SemVer (npm), plages SEMVER et GIT, Debian | npm, deb, git | NOT_SUPPORTED | – | Retourne UNDETERMINED, jamais une supposition |
| Validateur structuré des textes A5 (nombres FR/EN, versions, identifiants, unités) | – | PARTIALLY_VALIDATED | tests/test_report_validator.py | Testé sur cas synthétiques ; ne vérifie pas le sens des phrases ; mots-nombres seulement signalés |
| Mode sans LLM : textes de gabarit pour A5 | – | PARTIALLY_VALIDATED | tests/test_report_validator.py | 3 sections sur 8 ; de bout en bout impossible tant que les agents n'existent pas |
| Cohérence prompts ↔ schémas (formats, exemples) | – | TESTED | tests/test_prompts.py | Ne teste aucun comportement de LLM |
| Prompts des 5 agents avec un vrai LLM | – | EXPERIMENTAL | aucun | Taux de JSON valide et qualité jamais mesurés |
| Défenses contre l'injection de prompt (niveau contrat) | – | PARTIALLY_VALIDATED | tests/test_schemas.py | Résistance sémantique non testée (nécessite un vrai LLM) |
| Agents A1 à A5 opérationnels | – | NOT_SUPPORTED | – | Non implémentés |
| Workflow LangGraph (State, nœuds, Send, checkpoints, interruptions) | – | NOT_SUPPORTED | – | Étape 7 |
| Connecteurs OSV, NVD, GHSA, Grype, EPSS, KEV ; Syft | – | NOT_SUPPORTED | – | Non implémentés |
| Moteur de risque, validateurs de remédiation et d'atteignabilité | – | NOT_SUPPORTED | – | Prévus dans services/ |
| Stockage SQLite, dashboard Streamlit, rapport PDF | – | NOT_SUPPORTED | – | Non implémentés |
