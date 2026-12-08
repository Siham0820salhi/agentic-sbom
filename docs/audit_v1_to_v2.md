# Audit de consolidation : schémas v1 -> v2

Chaque écart a été reproduit par exécution sur la v1 avant correction.

| Zone | Constat v1 (reproduit) | Correction v2 |
|---|---|---|
| A1 | PURL dupliqués, arêtes dupliquées, cycles, compteurs faux, incohérence parent_purls/type : tous acceptés | Validations dans `SBOMResult` ; qualité recalculée à partir des composants |
| A1 | COMPLETE accepté sans version exacte ni preuve | COMPLETE exige versions exactes, aucun type inconnu, `completeness_evidence` |
| A1 | Docker absent du modèle ; le LLM choisissait un fichier | `TargetType` séparé de `Ecosystem` ; le LLM ne choisit qu'un `choice_id` offert par le code |
| A2 | Plage OSV = un triplet ; `Source` mêlait bases, scanner, enrichissements | Liste d'événements ordonnée ; `AdvisorySource` / `ScannerTool` / `EnrichmentSource` |
| A2 | EPSS float, KEV booléen sans provenance | `EPSSData`, `KEVData` avec `retrieved_at` ; None = pas de donnée |
| A3 | VALIDATED avec une citation et un texte libre ; REACHABLE fonction avec un simple IMPORT | Validation par `SymbolChecks` (existence + lien avéré) ; CALL obligatoire ; chemin et import parent pour les transitives |
| A4 | Mauvais `update_type`, commande shell, correctif non vérifié acceptés ; nom `chosen_candidate_id` ambigu | Liste blanche de commandes, cohérence PEP 440, règles de validation humaine ; `option_id` / `chosen_option_id` |
| A5 | Regex interdisant tout chiffre (rejetait "1 234,5" et "12 %") | Extraction structurée comparée à une fiche de faits typée |
| Config | `package-data` absent, `packaging` absent | Ajoutés et vérifiés sur un wheel construit |
