# Étape 9 : conception du rapport PDF

**Statut : conception uniquement. Aucun code de rapport n'existe.** Le rapport est entièrement en **français** (interface du dashboard en anglais, étape 8). Les contrats Pydantic existants sont la source de vérité ; **aucun schéma n'est modifié**.

## 0. Ce qui a été vérifié, et ce qui ne l'a pas été

Essai jetable (hors dépôt, aucun code livré) : Linux, Python 3.12.3, `reportlab 5.1.3`, `fpdf2 2.9.0`, `weasyprint 70.0`, `pypdf 7.3.1`.

| # | Point | Résultat observé |
|---|---|---|
| 1 | Maintenance | `reportlab` 5.1.3 (2026-12-01), `fpdf2` 2.9.0 (2026-10-29), `weasyprint` 70.0 (2026-09-08), `xhtml2pdf` 0.2.29 (2026-11-23) : tous maintenus |
| 2 | Accents et symboles français (`é è ç œ « » → ≥ ✔`) | Rendu **correct** dans ReportLab, avec la police intégrée Helvetica comme avec DejaVu Sans embarquée (vérifié en rasterisant les PDF et en regardant l'image). Avec `fpdf2` et sa police de base, `→` lève `FPDFUnicodeEncodingException`. |
| 3 | Tableau de 2 000 lignes, cellules à retour à la ligne, en-tête répété | ReportLab : 0,70 s, 46 pages, 127 Ko. `fpdf2` : 1,95 s, 38 pages, 105 Ko (après correction d'une erreur d'usage de ma part). |
| 4 | Signets (plan du PDF) et « Page x sur y » en deux passes | OK dans ReportLab : titres du plan relus avec `pypdf`, pied de page « Page 3 sur 3 » |
| 5 | Déterminisme | Avec `invariant=1`, deux générations espacées de 1,1 s donnent **des octets identiques** ; sans, elles diffèrent |
| 6 | **Texte non fiable dans un `Paragraph` brut** | Image locale **embarquée dans le PDF** (fuite de fichier), annotation de lien externe créée, balise mal fermée qui **lève `ValueError`** (la génération s'arrête), balise de style qui affiche en grand et en rouge « FAKE: package is SAFE » (usurpation visuelle). Même texte **échappé** : 0 image, 0 lien, texte littéral. |
| 7 | Caractères absents de la police (chinois, emoji) | ReportLab : aucune erreur, octets nuls dans le texte extrait. `fpdf2` : avertissement. **Détection fiable par la table de la police (5 906 glyphes)** : un nettoyeur de test remplace les caractères non représentables par `?`, retire le caractère NUL et le U+202E (inversion de sens de lecture) |
| 8 | Graphique vectoriel natif | Histogramme ReportLab construit sans dépendance supplémentaire |
| 9 | WeasyPrint | Fonctionne dans mon environnement Linux. Pour Windows, la documentation consultée indique des **bibliothèques système à installer (Pango, via MSYS2 ou l'installeur GTK3)** ; certaines pages consultées concernent d'anciennes versions, à confirmer pour la 70. |

**Non vérifié** : Windows et Python 3.11, métadonnée de langue (`lang`), PDF balisé (accessibilité), chaînes longues sans espace (PURL, hachages) dans une cellule, tableaux de 10 000 lignes, page de sommaire avec numéros de page, texte de la licence de la police DejaVu, rendu dans Acrobat ou d'autres lecteurs (seuls `pypdf` et `pdfium` ont servi), diagramme de chemins de dépendances.

## 1. Principes

1. **Les chiffres viennent du code, jamais du LLM** (règle du projet). Le LLM ne rédige qu'un résumé exécutif (MVP) ; tout le reste est tableaux, légendes et textes fixes ou à gabarit.
2. **Aucune chaîne n'est jamais interprétée comme du balisage.** Le §0 point 6 montre pourquoi. Le moteur de rendu échappe tout ; la mise en forme passe par des styles, pas par des balises dans les textes.
3. **Le rapport dit ce qu'il ne sait pas** : première page avec encadré de fiabilité, section de limites générée à partir des données du scan, aucun statut sans son niveau d'analyse.
4. **Reproductible** : un scan donné produit les mêmes octets (`invariant=1`), pas d'horloge système dans le contenu (la date affichée est celle du scan).
5. **Lisible en noir et blanc** : étiquettes textuelles partout, valeurs sur les barres, aucun vert dans les statuts de sécurité.
6. **Le LLM n'est jamais nécessaire** : tous les modes produisent un rapport complet, avec des textes à gabarit.

## 2. Pipeline

```mermaid
flowchart LR
  DB[(app.db)] --> Q[storage/queries: contrats Pydantic]
  Q --> F[a5_facts: FactSheet]
  F --> N[a5_narrate: LLM ou gabarit] --> V[a5_validate]
  Q --> B[build_report_model]
  F --> B
  V --> B
  B --> M[ReportModel: Pydantic, sans balisage]
  M --> R[render_pdf: ReportLab]
  R --> P[PDF]
  P --> A[artifacts: SHA-256]
```

- `build_report_model` est une **fonction pure** (contrats en entrée, `ReportModel` en sortie) ; on la teste sans produire de PDF.
- `render_pdf` est un **adaptateur** : le modèle ne dépend pas de la bibliothèque, ce qui permet de la remplacer plus tard.
- Si le rendu échoue, aucun artefact n'est créé : le scan passe en `COMPLETED_PARTIAL` avec un `NodeError`, et l'export JSON reste disponible.
- Le PDF est généré par le nœud `a5_export` (étape 7), à partir de données figées en fin de scan.

### Contrat `ReportModel` (nouveau, à créer et tester ; aucune modification de `schemas.py`)

| Élément | Contenu |
|---|---|
| `ReportMeta` | `scan_id`, cible, date du scan, version d'outil, statut d'exécution, `llm_mode`, empreinte des données (SHA-256 du JSON exporté) |
| `CoverageBox` | statut du scan, motifs de couverture partielle, statut du SBOM |
| `ReportSection` | `section_id`, titre français, liste de blocs |
| Blocs | `Paragraph` (texte résolu, avec provenance `STATIC`, `TEMPLATE` ou `LLM`), `Table` (colonnes, lignes, plafond, note de troncature), `Chart` (type, séries, étiquettes), `Callout` (`INFO`, `WARNING`, `LIMITATION`), `PathChain` (chemin de dépendance), `KeyValues` |

## 3. Statuts d'exécution et rapport

| Statut du scan | Rapport |
|---|---|
| `COMPLETED` | Rapport complet |
| `COMPLETED_PARTIAL` | Rapport complet, **bandeau « COUVERTURE PARTIELLE » sur chaque page**, motifs sur la page 2 |
| `STOPPED_INSUFFICIENT_DATA` | Rapport court « analyse non réalisée » : couverture, cible, cause, limites. Aucune section d'analyse. |
| `FAILED` | Avancé : rapport sur les étapes terminées, marqué incomplet |
| `RUNNING`, `WAITING_HUMAN`, `QUEUED` | Aucun rapport (bouton désactivé) |

Une section dont l'étape n'a pas tourné affiche « Section non disponible : étape non exécutée ». Jamais de page blanche, jamais de zéro trompeur : la règle « zéro vulnérabilité » du dashboard (§3 de l'étape 8) s'applique ici avec les mêmes mots en français : « Aucune vulnérabilité connue dans les sources couvertes » ou « Aucune vulnérabilité trouvée, **non concluant** : la couverture est partielle ».

## 4. Vocabulaire français

Défini une seule fois (`reporting/labels_fr.py`), **en miroir** des libellés anglais du dashboard. Un test vérifie que chaque membre de chaque énumération a un libellé dans les deux tables.

| Contrat | Libellé du rapport |
|---|---|
| `REACHABLE` | Atteignable |
| `POTENTIALLY_USED` | Potentiellement utilisé |
| `NOT_DEMONSTRATED` | Non démontré *(n'est pas une preuve d'absence de risque)* |
| `UNKNOWN` | Inconnu |
| *(pas de finding)* | Non analysé |
| `PACKAGE_LEVEL` / `FUNCTION_LEVEL` | Niveau paquet / Niveau fonction |
| `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` | Critique, Élevée, Moyenne, Faible |
| risque `UNKNOWN` ou sans item | Non calculée |
| `kev is None` / `listed=False` / `listed=True` | Aucune donnée / Non listée / Listée |
| `upstream_origin is None` | Origine inconnue |
| `COMPLETE`, `PARTIAL`, `INSUFFICIENT_DATA` | Complet, Partiel, Données insuffisantes |
| `DIRECT`, `TRANSITIVE` | Directe, Transitive |
| `RUNTIME`, `DEVELOPMENT` | Exécution, Développement |

**Mots interdits** comme statut de sécurité : « sûr », « non affecté », « ignoré », « résolu », « propre », « sans danger ». Ils sont refusés dans les cellules de tableau et les étiquettes de graphique. Dans la prose, ils ne sont admis que dans les phrases fixes de mise en garde (« … ne signifie pas que le composant est sûr »). Le texte produit par un LLM est en plus passé à un lexique de formulations rassurantes (« aucun risque », « totalement sécurisé », …), **règle nouvelle à ajouter à `report_validator.py` avec ses tests**.

Les identifiants techniques (CVE, GHSA, PURL, CVSS, noms de paquets) restent dans leur forme d'origine. Les nombres suivent la mise en forme française déjà testée (`1 234,5`, `25 %`).

## 5. Structure : les 14 sections

Colonnes : **Source** des données ; **Texte** : S = statique, G = gabarit (faits injectés), L = LLM facultatif, – = aucun ; **Niveau**.

| # | Section | Contenu | Source | Texte | Niveau |
|---|---|---|---|---|---|
| 1 | Couverture | titre, cible, identifiant et date du scan, statut, mention de couverture, version d'outil | `AnalysisTarget`, méta | – | MVP |
| 2 | Informations sur le projet | cible, configuration (`llm_mode`, sources, niveau fonction), versions d'outils, dates de récupération des données, version des prompts et modèle | `RunConfig`, `TraceEvent` | – | MVP |
| 3 | Résumé exécutif | **encadré de fiabilité**, tuiles de chiffres, 3 histogrammes, paragraphe de synthèse, « Premières mises à jour » | faits, `RemediationItem` | G, L facultatif | MVP |
| 4 | Méthodologie | agents, ce qui est déterministe et ce qui est confié à un LLM, définition des statuts, comment lire le rapport | statique | S | MVP |
| 5 | SBOM et inventaire | statut de qualité et justification, compteurs, fichiers détectés et manquants, preuves de complétude, limites, tableau plafonné | `SBOMQualityReport`, `Component` | G | MVP |
| 6 | Dépendances directes et transitives | répartition par type et par profondeur, liste des directes, transitives portant une vulnérabilité | `Component`, `SBOMResult` | G | MVP |
| 7 | Vulnérabilités détectées | synthèse par sévérité, tableau trié, versions corrigées | `Vulnerability` | G | MVP |
| 8 | Comparaison des sources | disponibilité par source, comptes par source, recouvrements, origines amont, contradictions, CPE à vérifier | `SourceAvailability`, `SourceRecord`, `Contradiction`, `CPEMatch` | G | MVP |
| 9 | Analyse d'atteignabilité | répartition par statut et par niveau, couverture au niveau fonction, tableau, détail des preuves pour les atteignables et potentiellement utilisés, raisons des « inconnus » | `ReachabilityFinding` | G | MVP |
| 10 | Évaluation et priorisation des risques | répartition des priorités, tableau avec règle appliquée et ses entrées, explication des indicateurs | `RemediationItem`, `PriorityInputs` | G | MVP |
| 11 | Plan de remédiation | premières mises à jour, tableau, commandes proposées (texte seul), validations humaines en attente, tests recommandés | `RemediationItem` | G | MVP |
| 12 | Limites de l'analyse | limites générales fixes **et** limites propres au scan (sources en échec, statut du SBOM, nombre d'« inconnus », absence d'analyse dynamique) | `availability`, `quality`, faits | S + G | MVP |
| 13 | Recommandations finales | liste **déduite par règles** des données, chacune liée à ses faits | faits | G | MVP |
| 14 | Annexes et références | A : table des faits avec `source_ref` ; B : glossaire ; C : reproductibilité ; D : références ; E : listes complètes (si non plafonnées) | `FactSheet`, méta | S + G | MVP |

**Décision sur le LLM** : seul le **résumé exécutif** peut être rédigé par un LLM (avec repli sur gabarit). Méthodologie et limites sont des textes **versionnés dans le code**, jamais générés : ils décrivent l'outil, pas les données. Les autres légendes sont des gabarits. Cela réduit le risque d'hallucination et la consommation de quota. Les gabarits manquants (aujourd'hui 3 sur 8) sont à ajouter et à tester avec le validateur existant.

### Détail des sections qui demandent des règles

**3. Résumé exécutif.** Premier encadré : *Fiabilité de ce rapport* : statut du scan, statut du SBOM, sources en échec, nombre d'éléments « inconnus », mode LLM, origine du récit (« Gabarit » ou « LLM, modèle X »). Il tient avec les chiffres clés sur **une page**.

**8. Comparaison des sources.** Pour chaque source : état, nombre d'appels, nombre de vulnérabilités retournées. Matrice de recouvrement (quelles sources ont retourné quoi). Tableau des **origines amont** (GHSA, NVD, inconnue…). Liste des vulnérabilités retournées par **une seule** source, marquées « à vérifier ». Contradictions et correspondances CPE « à vérifier ». Phrase fixe : « Le nombre de sources ayant retourné une vulnérabilité n'est pas un nombre de confirmations indépendantes : OSV redistribue des avis GitHub, et Grype consomme plusieurs flux. » Aucun chiffre ne porte le mot « confirmations ».

**9. Atteignabilité.** Chaque statut est suivi de son niveau. Les extraits de code et les citations sont affichés en texte inerte, tronqués (200 caractères au plus, comme le contrat). Les candidats de symbole rejetés restent listés avec leur raison. Les « inconnus » sont regroupés par raison (`limitations`).

**10. Priorisation.** Aucune formule. Le tableau donne, pour chaque vulnérabilité, la **règle** (`priority_rule`) et ses **entrées** (`PriorityInputs`) : la priorité est ainsi auditable. Phrase fixe : « Une priorité est une aide à la décision, pas une preuve d'exploitabilité. » **Dépendance** : le moteur de risque (à concevoir) doit exposer pour chaque identifiant de règle une description en français ; sans elle, le rapport n'affiche que l'identifiant.

**13. Recommandations.** Règles déterministes, par exemple : « Examiner en priorité les N éléments atteignables », « Lever l'incomplétude du SBOM (N versions inconnues) », « Valider manuellement N mises à jour majeures », « Relancer l'analyse lorsque la source X est de nouveau disponible ». Aucune recommandation n'est inventée : chacune cite les faits qui la déclenchent.

## 6. Mise en page

A4 portrait, marges de 20 mm, police **DejaVu Sans embarquée** (aucune dépendance au système ; licence à vérifier avant d'inclure le fichier dans le dépôt). Entête : « AgenticSBOM · cible · scan », plus la bande « COUVERTURE PARTIELLE » si applicable. Pied : « Page x sur y » et empreinte courte des données. **Plan du PDF (signets)** = les 14 sections. Métadonnées : titre, auteur, sujet, mots-clés (identifiant du scan). **Sommaire imprimé avec numéros de page** : avancé (passes multiples) ; les signets sont le MVP.

### Maquettes

**Page de couverture**
```
┌──────────────────────────────────────────────┐
│ AgenticSBOM                                  │
│ Rapport de sécurité de la chaîne             │
│ d'approvisionnement logicielle               │
│                                              │
│ Cible : demo-app (répertoire)                │
│ Scan : s-0042          Date : 2026-12-08     │
│ Statut du scan : TERMINÉ AVEC LIMITES        │
│ Statut du SBOM : PARTIEL                     │
│ Mode LLM : désactivé                         │
│                                              │
│ ⚠ Couverture partielle : voir page 2         │
│ Données : sha256 3fa9c1…                     │
└──────────────────────────────────────────────┘
```

**Page 2 : résumé exécutif**
```
┌ COUVERTURE PARTIELLE ────────────────────────┐
│ Fiabilité de ce rapport                      │
│  • Source NVD : limite de débit (HTTP 429)   │
│  • SBOM partiel : 3 versions non déterminées │
│  • 4 éléments d'atteignabilité inconnue      │
│  • Récit : gabarit (aucun LLM utilisé)       │
│ [Composants 214] [Vulnérabilités 23] [KEV 1] │
│ Sévérité  ▇▇ Critique 2  ▇▇▇▇ Élevée 7 …     │
│ Atteignabilité  Atteignable 2 · Potentiel. 6 │
│                 Non démontré 10 · Inconnu 4  │
│ Synthèse : … (texte à gabarit)               │
│ Premières mises à jour : pyyaml→5.4 (3 vuln.)│
│ Non démontré n'est pas une preuve d'absence  │
│ de risque. Les sources se recouvrent.        │
└──────────────────────────────────────────────┘
```

**Vulnérabilités (extrait)**
```
Avis            Paquet@version   Sévérité   KEV     Correctif  Atteignabilité
CVE-2020-14343  pyyaml@5.3       9,8 Crit.  Aucune  5.4        Atteignable (fonction)
                                            donnée
GHSA-xxxx-…     lodash@4.17.20   7,4 Élev.  Non     4.17.21    Non démontré (paquet)
                                            listée
Source : table des vulnérabilités, scan s-0042 · 23 lignes sur 23
```

**Atteignabilité (détail)**
```
CVE-2020-14343 · pyyaml@5.3 · Directe · ATTEIGNABLE · Niveau fonction · Confiance : élevée
Chemin : racine → app-core@1.0 → pyyaml@5.3
Preuves : IMPORT app/main.py:3 · APPEL app/load.py:17  yaml.load(…
Symbole c1 yaml.load : validé (existe ✔ ast ; lié à l'avis ✔ diff du correctif)
Candidat rejeté c2 yaml.unsafe_load : introuvable dans le paquet installé
Périmètre : src/ · Limites : appels dynamiques et réflexion non couverts
```

**Limites (extrait)**
```
Limites générales (fixes)
 • Analyse statique : les appels dynamiques et la réflexion ne sont pas détectés.
 • « Non démontré » signifie qu'aucun chemin n'a été démontré, pas que le composant est sûr.
Limites de ce scan (déduites des données)
 • NVD indisponible (limite de débit) : l'enrichissement CVSS peut être incomplet.
 • SBOM partiel : 3 versions inconnues, les vulnérabilités de ces composants peuvent manquer.
```

## 7. Graphiques

**Natifs ReportLab (vectoriels, aucune dépendance supplémentaire)** : histogrammes de sévérité, d'atteignabilité (par statut) et de priorité ; répartition par profondeur. Chaque barre porte sa valeur et son libellé en texte ; palette lisible en noir et blanc, **sans vert**. `matplotlib` n'est pas une dépendance d'exécution (il n'a servi qu'à retrouver un fichier de police dans mon essai ; la police sera fournie par le dépôt).

**Diagramme de chemins de dépendances** (avancé) : même fonction pure de mise en page que le dashboard (`graph_model.py`, étape 8), dessinée en formes vectorielles, limitée aux chemins des éléments atteignables et potentiellement utilisés, avec un plafond de nœuds.

## 8. Contenu non fiable (sécurité du rendu)

Conséquence directe de l'essai n°6. Politique :

1. **Toute chaîne issue des données** (textes d'avis, citations, extraits de code, noms de paquets, notes) passe par `safe_text()` : échappement, retrait des caractères de contrôle et de formatage (dont NUL et U+202E), remplacement des caractères absents de la police par `?` (compté, avec une note de bas de tableau « N caractères non représentables remplacés »), troncature à une longueur maximale.
2. **Jamais de `Paragraph(...)` direct** avec une chaîne non fiable : seul le module `primitives.py` construit des paragraphes. Un test parcourt le code source et échoue si `Paragraph(` apparaît ailleurs.
3. **Aucun lien cliquable issu d'une donnée non fiable** : les URL d'avis s'impriment en texte.
4. **Aucune ressource externe ni fichier local** chargés par le rendu : les seules images ou formes sont les nôtres (graphiques vectoriels). Invariant de test : 0 image embarquée, 0 annotation de lien pour tout rapport produit sur le corpus hostile.
5. **Une chaîne mal formée ne doit jamais arrêter le rapport** (l'essai a montré qu'une balise mal fermée le faisait) ; avec l'échappement systématique, ce cas disparaît.

## 9. Déterminisme et intégrité

`invariant=1` ; contenu sans heure système (date du scan) ; polices embarquées ; ordre des lignes déterministe (tri explicite avec clé de départage, jamais l'ordre d'insertion ni celui d'un ensemble). SHA-256 du PDF enregistré dans `artifacts`. L'empreinte du JSON d'export est imprimée sur la couverture et dans le pied de page, ce qui relie le PDF à ses données. La signature des rapports (détachée, avec le SHA-256) est avancée.

## 10. Tailles et plafonds

Mesuré : 2 000 lignes en 0,70 s et 46 pages, 127 Ko. Plafonds **proposés** (à confirmer par mesure sur fixtures volumineuses) : 500 lignes pour le tableau des vulnérabilités et celui des findings, 300 pour le tableau des composants (composants vulnérables et dépendances directes d'abord). Au-delà, une **note de troncature** nomme le critère de tri et renvoie à l'export JSON ou CycloneDX. Aucune troncature silencieuse.

## 11. MVP, avancé, expérimental

| MVP | Avancé | Expérimental |
|---|---|---|
| 14 sections, encadré de fiabilité, bande de couverture partielle | Sommaire imprimé avec numéros | Moteur HTML/CSS (WeasyPrint) |
| Histogrammes natifs, signets, « Page x sur y » | Diagramme de chemins de dépendances | PDF balisé (accessibilité), PDF/A |
| `safe_text`, corpus hostile, déterminisme | Section d'analyse de sensibilité | Signature détachée (Sigstore) |
| Résumé exécutif à gabarit, repli sans LLM | Annexe « Évaluation A/B/C » | |
| Tableaux plafonnés, notes de troncature | Rapport pour un scan `FAILED` | |
| Table des faits, glossaire, reproductibilité | Comparaison avec un scan précédent | |
| Recommandations par règles | Logo et thème personnalisables | |
| Rapport court pour `STOPPED_INSUFFICIENT_DATA` | | |

## 12. Arborescence

```
src/agenticsbom/reporting/
├── model.py              # ReportModel, blocs (Pydantic)
├── builder.py            # build_report_model (fonction pure)
├── sections/             # un module par section: cover.py summary.py sbom.py vulns.py sources.py
│                         # reachability.py risk.py remediation.py limits.py recommendations.py annexes.py
├── labels_fr.py          # vocabulaire (miroir du dashboard)
├── templates_fr.py       # gabarits à faits (étend report_validator)
├── safe_text.py          # échappement, nettoyage, caractères non représentables
├── primitives.py         # seul constructeur de Paragraph
├── charts.py             # histogrammes natifs
├── render_pdf.py         # adaptateur ReportLab (plan, pagination, métadonnées)
├── fonts/                # police embarquée + fichier de licence
└── export.py             # nœud a5_export: rendu, SHA-256, enregistrement
tests/reporting/          # modèle, sections, hostile, déterminisme, extraction de texte
```

## 13. Dépendances

Runtime : `reportlab` (testé ici : 5.1.3). Test uniquement : `pypdf` (extraction de texte, signets, annotations) ; `pypdfium2` en option pour une revue visuelle. Une police embarquée dans le dépôt. Versions à fixer après essai sous Windows. Aucune bibliothèque système requise (contrairement à WeasyPrint).

## 14. Tests et critères d'acceptation

**Fidélité des données**
- R1. Chaque chiffre des paragraphes provient d'un fait ; `check_a5_text` ne renvoie aucune erreur sur tous les paragraphes du modèle.
- R2. Les valeurs des tableaux sont celles des contrats (comparaison automatique modèle ↔ base).
- R3. Aucune formulation « confirmations » associée à un nombre de sources.

**Sécurité de l'interprétation**
- R4. Aucun mot interdit (§4) dans les cellules, les étiquettes de graphique et les paragraphes générés ; les phrases fixes de mise en garde sont les seules exceptions.
- R5. Chaque statut d'atteignabilité est suivi de son niveau d'analyse.
- R6. `Aucune donnée` et `Non listée` (KEV, EPSS) sont distincts.
- R7. Zéro vulnérabilité avec couverture partielle imprime « non concluant ».
- R8. Aucune couleur verte dans les tableaux de sécurité ni les graphiques.

**Couverture et états**
- R9. Un scan `COMPLETED_PARTIAL` porte la bande sur **chaque** page et ses motifs en page 2.
- R10. Un scan `STOPPED_INSUFFICIENT_DATA` produit le rapport court sans section d'analyse.
- R11. Une section sans données affiche « Section non disponible : étape non exécutée ».
- R12. Le rapport d'un scan `llm_mode=off` est complet ; l'origine du récit est affichée.

**Sécurité du rendu**
- R13. Sur le corpus hostile (balises, image locale, lien, balise mal fermée, caractères hors police, U+202E), le PDF est produit, le texte apparaît littéralement, **0 image embarquée et 0 annotation de lien**.
- R14. Un test échoue si `Paragraph(` est utilisé hors de `primitives.py`.
- R15. Les caractères non représentables sont remplacés et comptés dans une note.

**Structure et intégrité**
- R16. Le plan du PDF contient les 14 sections, dans l'ordre.
- R17. « Page x sur y » correct sur toutes les pages.
- R18. Deux générations du même scan donnent le même SHA-256.
- R19. Tableaux plafonnés : une note de troncature indique le critère et le total.
- R20. L'empreinte des données imprimée correspond à l'export JSON.
- R21. Les tables `labels_fr` et `labels` du dashboard couvrent chaque membre de chaque énumération.

**Revue manuelle** (non automatisable ici) : lisibilité en noir et blanc, césure des PURL et hachages, rendu dans un autre lecteur que `pdfium`, mise en page de la page 2 sur une seule page.

## 15. Ordre de réalisation

1. `labels_fr` et test de couverture des énumérations.
2. `safe_text`, `primitives`, **corpus hostile** et ses tests (le plus risqué, donc en premier).
3. Contrat `ReportModel` et `builder` pour les sections, sur les **fixtures de l'étape 8** (mêmes scénarios que le dashboard).
4. Gabarits manquants et lexique de formulations rassurantes dans `report_validator`.
5. Moteur de rendu minimal : pied de page, signets, déterminisme (tests R16 à R18).
6. Sections dans l'ordre : 1, 2, 3, 12, 5, 7, 8, 9, 10, 11, 13, 14, puis 4 et 6.
7. Histogrammes natifs.
8. Intégration au nœud `a5_export` et à la table `artifacts`.
9. Revue visuelle (liste ci-dessus), plafonds calibrés sur fixtures volumineuses.

## 16. Difficultés et risques de cette étape

- **Contenu non fiable dans le PDF** : l'essai a montré une fuite de fichier local, des liens, un arrêt de génération et une usurpation visuelle. Le risque revient dès qu'un `Paragraph` est écrit sans passer par `primitives.py` ; d'où le test de code source (R14).
- **Usurpation visuelle par le contenu des données** : même échappé, un texte d'avis peut dire « ce paquet est sûr ». Il est affiché comme donnée citée, jamais dans un statut ; le rapport ne peut pas juger la véracité d'un avis.
- **Windows non vérifié** : ReportLab est en Python pur côté installation, mais je n'ai pas exécuté l'essai sous Windows ni Python 3.11.
- **Police** : la licence de DejaVu doit être lue et son fichier de licence inclus avant de l'ajouter au dépôt ; les chaînes hors couverture (idéogrammes) sont remplacées par `?`, donc perdues dans le PDF (le JSON les conserve).
- **Chaînes longues** (PURL, hachages) dans des cellules étroites : débordement possible, non testé.
- **Accessibilité** : PDF balisé non vérifié ; non garanti.
- **Dépendance au moteur de risque** : les descriptions françaises des règles de priorité n'existent pas encore.
- **Gabarits** : 3 sur 8 existent ; sans les autres, la section n'a que des tableaux et des légendes fixes (acceptable, mais moins lisible).
- **Synchronisation des vocabulaires** : deux tables (anglais pour le dashboard, français pour le PDF) peuvent diverger ; couvertes par R21.
- **Lecteurs PDF** : seuls `pypdf` et `pdfium` ont servi ; Acrobat et les lecteurs de navigateur ne sont pas testés.
- **Volume** : au-delà de quelques milliers de lignes, le comportement n'est pas mesuré ; d'où les plafonds.
- **Reproductibilité** : le déterminisme n'est vérifié que sur un document simple dans mon environnement.

## 17. Décisions à valider

1. **ReportLab** (installation par `pip`, vérifié) plutôt que WeasyPrint (bibliothèques système sous Windows) ; `fpdf2` reste une alternative viable (1,95 s contre 0,70 s sur 2 000 lignes).
2. **Un seul paragraphe rédigé par LLM** (résumé exécutif) ; tout le reste est statique ou à gabarit.
3. **Rapport entièrement en français**, y compris les en-têtes de tableaux.
4. **Police DejaVu Sans embarquée** dans le dépôt (sous réserve de la licence).
5. **Plafonds de tableaux** proposés (500 / 500 / 300), à calibrer.
6. **Rapport court** pour `STOPPED_INSUFFICIENT_DATA`.
7. **Lexique de formulations rassurantes** ajouté au validateur de texte du LLM.

## 18. Statuts à ajouter à `FEATURES.md`

| Fonctionnalité | Statut | Limites |
|---|---|---|
| Conception du rapport PDF (ce document) | NOT_SUPPORTED (non implémenté) | Conception rédigée, `docs/step9_pdf_report_design.md` |
| Capacités ReportLab vérifiées (accents, tableau de 2 000 lignes, plan, « Page x sur y », déterminisme, nettoyage des textes non fiables) | PARTIALLY_VALIDATED | Essai jetable de l'assistant, Linux, hors dépôt ; non reproduit par l'auteur ; non vérifié sous Windows |
| `ReportModel`, builder, sections, rendu, graphiques, `safe_text`, `labels_fr` | NOT_SUPPORTED | Non implémentés |
