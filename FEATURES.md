# Fonctionnalités et maturité

Environnement de validation de l'auteur : Windows, Python 3.11.9, pydantic 2.14.4, packaging 26.4, pytest 9.2.0 (**259 tests réussis, exécutés par l'auteur le 2026-12-10**).

**Reproductibilité vérifiée le 2026-12-11** : sur un second poste Windows, à partir d'un clone neuf du dépôt GitHub et des seules instructions d'installation (`py -3.11 -m venv .venv`, `pip install -e ".[dev]"`), les versions résolues sont identiques (Python 3.11.9, pydantic 2.14.4, packaging 26.4, pytest 9.2.0) et **259 tests réussissent en 1,55 s**. Aucune différence de comportement entre les deux environnements.

**Statuts**
- **TESTED** : implémenté, tests présents dans le dépôt, exécutés et réussis.
- **PARTIALLY_VALIDATED** : implémenté ou vérifié en partie ; la limite est écrite dans la colonne « Limites ».
- **EXPERIMENTAL** : conçu ou rédigé, jamais validé en conditions réelles.
- **NOT_SUPPORTED** : non implémenté. Une conception rédigée n'est pas une implémentation.

**Règles de ce fichier** : un statut TESTED exige un test du dépôt ; chaque ligne porte la date de sa dernière validation ; on met le fichier à jour à chaque évolution importante ; un essai de l'assistant hors dépôt n'est jamais compté comme TESTED.

| Fonctionnalité | Écosystème | Statut | Tests ou preuve | Limites connues | Validée le |
|---|---|---|---|---|---|
| Contrats Pydantic A1 (SBOM : doublons, arêtes, cycles, cohérence parent/enfant, compteurs, qualité) | Tous | TESTED | tests/test_schemas.py | Validation structurelle seulement ; aucun SBOM réel n'a été généré | 2026-12-10 |
| Contrats Pydantic A2 (plages OSV à événements, provenance, EPSS/KEV, contradictions, couverture partielle) | Tous | TESTED | tests/test_schemas.py | Format réel des réponses OSV/NVD non encore confronté aux schémas | 2026-12-10 |
| Contrats Pydantic A3 (états d'atteignabilité, preuves, symboles validés par code) | Tous | TESTED | tests/test_schemas.py | Aucune analyse réelle d'atteignabilité n'existe | 2026-12-10 |
| Contrats Pydantic A4 (priorité justifiée, commandes en liste blanche, validation humaine) | Tous | TESTED | tests/test_schemas.py | `update_type` vérifiable uniquement pour PyPI | 2026-12-10 |
| Comparaison de versions PEP 440, plages OSV ECOSYSTEM | PyPI | TESTED | tests/test_version_matcher.py | Aucune donnée OSV réelle utilisée | 2026-12-10 |
| Cohérence prompts et schémas (formats, exemples) | – | TESTED | tests/test_prompts.py | Ne teste aucun comportement de LLM | 2026-12-10 |
| Test d'architecture des imports (couches, portes d'effets de bord, interdits de sécurité, absence de caractère invisible dans nos sources) | – | TESTED | tests/architecture/test_import_rules.py (44 tests) | Lit les imports écrits dans le code ; les imports dynamiques lui échappent | 2026-12-11 |
| Validateur structuré des textes A5 (nombres FR/EN, versions, identifiants, unités) | – | PARTIALLY_VALIDATED | tests/test_report_validator.py | Cas synthétiques ; ne vérifie pas le sens des phrases ; mots-nombres seulement signalés | 2026-12-10 |
| Mode sans LLM : textes de gabarit pour A5 | – | PARTIALLY_VALIDATED | tests/test_report_validator.py | 3 sections sur 8 ; de bout en bout impossible tant que les agents n'existent pas | 2026-12-10 |
| Défenses contre l'injection de prompt (niveau contrat) | – | PARTIALLY_VALIDATED | tests/test_schemas.py | Résistance sémantique non testée (nécessite un vrai LLM) | 2026-12-10 |
| Prompts inclus dans le paquet construit (`package-data`) | – | PARTIALLY_VALIDATED | wheel construit dans l'environnement de l'assistant (Linux) | Non reproduit sous Windows ; les tests de l'auteur lisent le mode éditable | 2026-12-08 |
| Comportements LangGraph vérifiés (Send, réducteurs, fan-out vide, max_concurrency, sous-graphe en boucle, interruption et reprise SQLite, objets Pydantic dans les checkpoints, allow-list du sérialiseur) | – | PARTIALLY_VALIDATED | essai jetable de l'assistant, Linux, hors dépôt (docs/step7_langgraph_workflow.md §0) | Non reproduit par l'auteur ; non vérifié sous Windows ni Python 3.11 ; mode strict du sérialiseur non concluant | 2026-12-08 |
| Capacités Streamlit, Plotly, SQLite en mode WAL et AppTest vérifiées | – | PARTIALLY_VALIDATED | essai jetable de l'assistant, Linux, hors dépôt (docs/step8_dashboard_design.md §0) | Non reproduit par l'auteur ; non vérifié sous Windows ; clic Plotly et `run_every` non vérifiés | 2026-12-08 |
| Capacités ReportLab vérifiées (accents, tableau de 2 000 lignes, plan, « Page x sur y », déterminisme, nettoyage des textes non fiables) | – | PARTIALLY_VALIDATED | essai jetable de l'assistant, Linux, hors dépôt (docs/step9_pdf_report_design.md §0) | Non reproduit par l'auteur ; non vérifié sous Windows | 2026-12-10 |
| Génération de fichiers de verrouillage `uv.lock` avec graphe transitif réel ; score CVSS calculé depuis un vecteur v3.1 | PyPI | PARTIALLY_VALIDATED | essai jetable de l'assistant, Linux, hors dépôt | Non reproduit par l'auteur ; CVSS v4 non vérifié | 2026-12-10 |
| Prompts des 5 agents avec un vrai LLM | – | EXPERIMENTAL | aucun | Taux de JSON valide et qualité jamais mesurés | 2026-12-10 |
| Comparaison SemVer (npm), plages SEMVER et GIT, Debian | npm, deb, git | NOT_SUPPORTED | – | Retourne UNDETERMINED, jamais une supposition | 2026-12-10 |
| Agents A1 à A5 opérationnels | – | NOT_SUPPORTED | – | Non implémentés | 2026-12-10 |
| Workflow LangGraph (State, nœuds, routeurs, sous-graphe A3, interruptions, checkpoints) | – | NOT_SUPPORTED | – | Conception rédigée (docs/step7_langgraph_workflow.md), non implémentée | 2026-12-10 |
| Contrats d'exécution (RunConfig, RunStatus avec QUEUED et CANCELLED, NodeError, TraceEvent, RepoInventory, SourceRawResult, ReviewItem, HumanDecision) | – | TESTED | tests/runtime/test_contracts.py (72 tests) | Validation structurelle seulement ; aucun scan réel n'a encore produit ces objets ; l'allow-list du sérialiseur reste à générer (tâche E6-04) | 2026-12-11 |
| Configuration (`Settings`, secrets `SecretStr`, chemins, limites réseau et d'exécution, lecture du `.env` sans dépendance) | – | TESTED | tests/config/test_settings.py (72 tests) | Le masquage est vérifié sur `repr`, `str`, l'export JSON et `describe()` ; le masquage dans les journaux arrive avec `security/secrets.py` (tâche E0-04) | 2026-12-11 |
| Nettoyage du texte non fiable (`security/untrusted.py` : NUL, caractères de contrôle, contrôles bidirectionnels dont U+202E, espaces de largeur nulle, BOM, normalisation NFC, troncature comptée, encadrement `<untrusted_data>` infalsifiable) | – | TESTED | tests/security/test_untrusted.py (49 tests, corpus hostile) | Nettoyage structurel seulement : un avis nettoyé peut toujours affirmer qu'un paquet est sûr, il est affiché comme donnée citée. Résistance sémantique à l'injection non testée (nécessite un vrai LLM) | 2026-12-11 |
| Masquage des secrets (`security/secrets.py` : valeurs connues, en-têtes `Authorization`, `api_key=`, paramètres d'URL, filtre et formateur de journal, message d'exception nettoyé) | – | TESTED | tests/security/test_secrets.py (42 tests) | Une valeur de moins de 8 caractères n'est pas enregistrée (remplacement trop destructeur) ; les formes non prévues ne sont couvertes que si la valeur est enregistrée | 2026-12-11 |
| Ports et `Toolbox` (7 interfaces : Clock, SourceClient, EnrichmentClient, LlmClient, Exporter, ScanRepository, ToolRunner) et faux de test | – | TESTED | tests/runtime/test_ports.py (48 tests) | Interfaces seulement : aucune implémentation réelle n'existe encore (tools, storage, reporting non écrits) ; les signatures seront affinées à l'implémentation de chaque outil | 2026-12-11 |
| Connecteurs OSV, NVD, GHSA, Grype, EPSS, KEV ; Syft ; analyse de lockfiles | – | NOT_SUPPORTED | – | Non implémentés | 2026-12-10 |
| Moteur de risque, validateurs de remédiation et d'atteignabilité | – | NOT_SUPPORTED | – | Prévus dans services/ | 2026-12-10 |
| Stockage SQLite (SQLAlchemy) et processus worker | – | NOT_SUPPORTED | – | Esquisse seulement (docs/step8_dashboard_design.md §7.2) | 2026-12-10 |
| Dashboard Streamlit (pages, viewmodels, fixtures) | – | NOT_SUPPORTED | – | Conception rédigée (docs/step8_dashboard_design.md), non implémentée | 2026-12-10 |
| Rapport PDF (ReportModel, rendu, graphiques, `safe_text`) et exports JSON, CycloneDX, VEX | – | NOT_SUPPORTED | – | Conception rédigée (docs/step9_pdf_report_design.md), non implémentée | 2026-12-10 |
| Modules `config`, `security`, `tools`, `agents`, `orchestration`, `storage`, `worker`, `cli`, `insights` | – | NOT_SUPPORTED | – | Arborescence conçue (docs/step10_project_structure.md), aucun module créé | 2026-12-10 |
| Protocole d'évaluation (vérité terrain, configurations A, B, C) | – | NOT_SUPPORTED | – | Prévu à l'étape 13 ; aucun projet de test annoté | 2026-12-10 |
