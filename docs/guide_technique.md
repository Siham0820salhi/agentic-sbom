# Guide technique — comprendre le projet fichier par fichier

Ce document explique **ce que fait chaque fichier, pourquoi il existe, et ce qu'il faut
en retenir**. Il est écrit pour qu'on puisse défendre le projet sans l'avoir
entièrement en tête.

Le code fait **8 721 lignes** réparties en 38 modules (47 fichiers, dont 9 `__init__.py`), et les tests **8 668 lignes**.
Ce rapport presque un pour un n'est pas un hasard : dans ce projet, les tests ne
vérifient pas seulement que le code marche, ils vérifient qu'il reste honnête.

---

## 1. Par où commencer

Si vous n'avez le temps de lire que **six fichiers**, lisez ceux-ci, dans cet ordre :

| Ordre | Fichier | Pourquoi celui-là |
|---|---|---|
| 1 | `src/agenticsbom/schemas.py` | Les contrats de données. C'est le cœur du projet : toutes les règles d'honnêteté y sont écrites. |
| 2 | `src/agenticsbom/cli.py` | Le câblage réel des cinq agents. On y voit le pipeline complet en une page. |
| 3 | `src/agenticsbom/services/reachability.py` | L'analyse qui répond à la question de recherche. |
| 4 | `src/agenticsbom/orchestration/routing.py` | Toutes les décisions du graphe, en fonctions pures. |
| 5 | `src/agenticsbom/services/remediation.py` | Les huit règles de priorité. |
| 6 | `src/agenticsbom/tools/osv.py` | Le contact avec les vraies données. |

---

## 2. Le parcours d'un scan, de la commande au rapport

Voici ce qui se passe réellement quand on tape :

```powershell
agenticsbom scan --path .\evaluation\corpus\webapp --allow-any-path --scan-id demo
```

| Étape | Fichier | Ce qui se passe |
|---|---|---|
| 1 | `cli.py` → `main()` | Lit les arguments, charge la configuration |
| 2 | `config.py` → `load_settings()` | Lit `.env` puis l'environnement, construit `Settings` |
| 3 | `security/paths.py` → `check_shape()` | Vérifie que le chemin est acceptable |
| 4 | `cli.py` → `run_scan()` | Construit le client HTTP, les connecteurs, les 19 nœuds |
| 5 | `orchestration/graph.py` → `build_scan_graph()` | Assemble le graphe LangGraph |
| 6 | **nœud `a1_detect`** | `tools/lockfiles.py` trouve les fichiers, `tools/python_imports.py` lit les imports du code |
| 7 | **nœud `a1_build`** | `services/sbom_builder.py` construit le `SBOMResult` validé |
| 8 | **routeur** `route_after_a1` | Si l'inventaire est inutilisable → `finalize` |
| 9 | **nœud `a2_query_source`** | `tools/osv.py` → `query_batch()` : une requête pour tous les paquets |
| 10 | **nœud `a2_merge`** | Récupère le détail de chaque avis, **réécrit les alias CVE** |
| 11 | **nœud `a2_enrich`** | `tools/nvd.py` si `--nvd`, sinon marque la source « ignorée » |
| 12 | **nœud `a2_consolidate`** | `tools/osv.py` → `parse()` puis `services/version_matcher.py` vérifie les versions |
| 13 | **nœud `a3_analyze_vuln`** ×N | `services/reachability.py` → `analyse()`, une tâche par vulnérabilité |
| 14 | **nœud `a4_plan_vuln`** ×N | `services/remediation.py` → `plan()` |
| 15 | **nœud `a5_facts`** | Construit la `FactSheet` : tous les chiffres du rapport |
| 16 | **nœud `a5_export`** | `reporting/cyclonedx.py` construit le SBOM standard |
| 17 | **nœud `finalize`** | `orchestration/errors.py` → `finalize_update()` calcule le statut |
| 18 | `cli.py` → `build_report()` | Assemble le JSON et les métriques |
| 19 | `reporting/html_report.py` | Écrit `rapport.html` |

Trois fichiers sont écrits : `scan.json`, `sbom.cdx.json`, `rapport.html`.

---

## 3. Les couches et le sens des dépendances

```
cli, worker          ← peuvent tout importer (câblage)
dashboard, reporting ← insights, storage, services, security
orchestration        ← agents et en dessous  (seul à importer langgraph)
agents               ← tools et en dessous
tools                ← services, security, runtime, schemas, config
services, insights   ← schemas, runtime, security
security             ← config
schemas, runtime, config ← rien (ou presque)
```

**La règle est vérifiée par un test** (`tests/architecture/test_import_rules.py`) qui lit
les imports écrits dans le code. Un module qui importe au-dessus de lui fait échouer la
suite. Ce n'est pas une convention, c'est une barrière.

---

## 4. Les fichiers, un par un

### 4.1 Les contrats — la couche qui porte les règles

#### `schemas.py` — **997 lignes, le fichier le plus important**

Les contrats des cinq agents, écrits avec Pydantic. Ce ne sont pas de simples
structures de données : **ils refusent toute valeur qui enfreint une règle métier**.

Les quatre règles les plus importantes qu'il encode :

```python
class ReachabilityStatus(str, Enum):
    # NOT_AFFECTED deliberately does not exist here.
    REACHABLE = "REACHABLE"
    NOT_DEMONSTRATED = "NOT_DEMONSTRATED"
    UNKNOWN = "UNKNOWN"
    POTENTIALLY_USED = "POTENTIALLY_USED"
```

1. **Le statut « non affecté » n'existe pas.** Impossible à produire, même par erreur.
2. **Un statut doit porter sa preuve.** `REACHABLE` sans preuve d'import est refusé ;
   `NOT_DEMONSTRATED` sans périmètre analysé est refusé.
3. **Les commandes sont en liste blanche.** `is_safe_command()` refuse tuyaux,
   redirections et chaînage ; le champ `executed` ne peut valoir que `False`.
4. **Compter des bases n'est pas un score.** Les propriétés s'appellent
   `databases_returned` et `independent_origins_known`, jamais « confirmations ».

À la fin du fichier, les fonctions `check_a1_against_choices`, `check_a2_against_input`,
`check_a3_quotes`, `check_a4_against_options` : ce sont les **contrôles croisés** qui
vérifieraient une sortie de modèle de langage contre son entrée.

> **Si vous ne devez retenir qu'une chose de ce fichier** : les erreurs ne sont pas
> évitées par discipline, elles sont rendues impossibles à écrire.

Tests : `tests/test_schemas.py` (250 tests).

#### `runtime/contracts.py` — 330 lignes

Les contrats de l'**exécution**, par opposition aux contrats métier : comment un scan
est configuré (`RunConfig`), dans quel état il est (`RunStatus`), ce qui s'est passé
(`TraceEvent`, `NodeError`), ce qu'on a demandé à l'humain (`ReviewItem`,
`HumanDecision`).

Deux défenses **par construction** :

- `TraceEvent.counters` est un `dict[str, int]`. **Une clé d'API ne rentre pas dans un
  entier** : aucun secret ne peut voyager dans une trace.
- `HumanDecision` n'a aucun champ de statut technique : une décision humaine ne peut
  pas changer une atteignabilité.

Et une règle fine : un `ReviewItem` d'atteignabilité n'accepte que `ACKNOWLEDGED`,
jamais `APPROVED`. Un humain ne décide pas qu'un chemin existe.

#### `runtime/ports.py` — 240 lignes

Les **sept interfaces** par lesquelles un nœud touche le monde extérieur : `Clock`,
`SourceClient`, `EnrichmentClient`, `LlmClient`, `Exporter`, `ScanRepository`,
`ToolRunner`, plus la `Toolbox` qui les regroupe.

Pourquoi : un nœud doit produire un PDF, mais la couche `agents` n'a pas le droit
d'importer `reporting`. Il appelle donc `toolbox.exporter.export(...)`. En test, on
branche des faux — c'est ce qui permet d'exécuter tout le graphe sans réseau ni modèle.

Un test compte les interfaces et **échoue au-delà de sept** : garde-fou contre la
sur-ingénierie.

#### `runtime/inventory.py` — 80 lignes

Structures simples échangées entre les outils qui lisent des fichiers et les services
qui calculent : `RawComponent`, `ParsedFile`, `ImportSite`, `ImportScan`. Elles sont ici
parce que `services` n'a pas le droit d'importer `tools`.

#### `config.py` — 299 lignes

**La seule porte vers l'environnement.** Le test d'architecture refuse toute lecture de
variable d'environnement ailleurs.

L'astuce de conception : `Settings.from_env(mapping)` est une **fonction pure** qui
prend un dictionnaire. Les 72 tests de configuration tournent donc sans toucher à la
machine. Seule `load_settings()` lit le vrai environnement.

Les secrets sont des `SecretStr`, et `describe()` répond « configuré » ou « non
configuré », jamais la valeur.

### 4.2 La sécurité — les portes

#### `security/untrusted.py` — 178 lignes

Nettoie tout texte venu de l'extérieur. Trois menaces traitées :

- **U+202E** inverse le sens de lecture : `report_‹RLO›txt.exe` s'affiche
  `report_exe.txt` ;
- **espace de largeur nulle** : `yaml‹ZWSP›.load` échappe à un filtre tout en restant
  lisible ;
- **octet NUL et caractères de contrôle** : cassent parseurs et moteurs de rendu.

Et la fonction la plus importante, `wrap_for_llm()` : elle encadre les données dans
`<untrusted_data>` **et neutralise toute balise de clôture trouvée dans le contenu**.
Sans cela, un avis contenant `</untrusted_data>` sortirait de son cadre et la suite de
son texte serait lue comme une instruction.

#### `security/secrets.py` — 153 lignes

Masque les clés. Deux défenses complémentaires : les **valeurs connues** (remplacées
partout, les plus longues d'abord) et les **formes connues** (`Authorization: Bearer`,
`api_key=`, `?token=`) — qui couvrent même une clé jamais déclarée.

`safe_exception_message()` se branche directement sur `NodeError` : un message d'erreur
réseau citant une URL avec sa clé arrive nettoyé.

#### `security/paths.py` — 176 lignes

La règle tient en une phrase : **un chemin est accepté seulement si, après résolution
complète, il est dans une racine autorisée**. Résoudre d'abord est ce qui rend un lien
ou une jonction inoffensif.

Les pièges Windows traités : chemins réseau `\\serveur`, noms réservés (`CON`, `NUL`,
`COM1`), composant finissant par un point (Windows le supprime en silence), et le piège
du préfixe — `C:\projects-evil` ne doit pas passer pour être dans `C:\projects`.

#### `security/uploads.py` — 161 lignes

Quatre contrôles dans l'ordre, chacun protégeant le suivant : **nom** (9 fichiers
connus, correspondance exacte) → **taille** → **octets** (pas de NUL, UTF-8) →
**structure** (un `.json` doit être du JSON). Le nom de stockage est généré : le nom
envoyé par l'utilisateur ne touche jamais le disque.

### 4.3 Les services — la logique pure

Aucun de ces fichiers ne touche le réseau, un fichier ou une horloge. Ils sont donc
testables instantanément.

#### `services/version_matcher.py` — 129 lignes

Compare les versions selon **PEP 440**, jamais comme des chaînes de caractères.
Implémente l'algorithme d'intervalles d'OSV (`introduced`, `fixed`, `last_affected`).

Pour les écosystèmes non pris en charge, renvoie `UNDETERMINED`, **jamais une
supposition**. C'est la règle qui empêche un faux « non affecté » sur npm.

#### `services/cvss.py` — 121 lignes

OSV donne des **vecteurs CVSS sans note numérique**, alors que le contrat exige un
nombre. Ce fichier calcule la note à partir du vecteur, selon la formule publiée v3.0 et
v3.1.

Deux décisions importantes :
- **la version est lue dans le préfixe du vecteur**, pas dans le champ `type` d'OSV, qui
  ne distingue pas 3.0 de 3.1 ;
- **le CVSS 4.0 renvoie `None`** : sa formule est une table de correspondance, pas une
  équation. Une approximation serait un score inventé.

Les tests vérifient cinq vecteurs de référence publiés (9.8, 7.8, 7.5, 6.1).

#### `services/sbom_builder.py` — 164 lignes

Transforme un fichier de dépendances lu en `SBOMResult` validé : composants, arêtes du
graphe, profondeurs, et **qualité calculée**.

La qualité n'est jamais déclarée : `COMPLETE` exige toutes les versions exactes, tous
les types connus **et** une preuve explicite. La présence d'un fichier de verrouillage
est informative, jamais suffisante.

#### `services/names.py` — 56 lignes

Le problème que personne ne voit venir : une bibliothèque s'installe sous un nom et
s'importe sous un autre. `PyYAML` → `yaml`, `Pillow` → `PIL`, `beautifulsoup4` → `bs4`.

Trois niveaux de certitude : table d'alias (sûr) → convention `-` devient `_` (**marquée
comme convention**, pas comme fait) → rien, et l'atteignabilité reste inconnue.

#### `services/reachability.py` — 180 lignes, **le cœur du sujet**

Répond à la question de recherche. Quatre statuts, produits dans cet ordre :

| Condition | Statut |
|---|---|
| Le paquet est importé par le code analysé | `POTENTIALLY_USED` + preuve `fichier:ligne` |
| Il est transitif et un parent est importé | `POTENTIALLY_USED` + chemin de dépendance |
| Rien ne l'importe, et on savait où chercher | `NOT_DEMONSTRATED` + périmètre + limites |
| Nom d'import inconnu, ou rien à analyser | `UNKNOWN` |

**`REACHABLE` n'est jamais produit.** Le fichier le dit en commentaire et un test le
vérifie : l'établir demanderait de démontrer que la fonction vulnérable est appelée.
C'est la retenue qui coûte au projet son résultat le plus spectaculaire, et c'est ce qui
le rend défendable.

#### `services/remediation.py` — 179 lignes

Les **huit règles de priorité**, et la construction des options de correction.

```
R1-USED-CRITICAL          paquet utilisé, CVSS ≥ 9   → CRITIQUE
R2-USED-HIGH              paquet utilisé, CVSS ≥ 7   → ÉLEVÉE
R3-USED                   paquet utilisé             → MOYENNE
R4-UNKNOWN-CRITICAL       inconnu, CVSS ≥ 9          → ÉLEVÉE
R5-UNKNOWN                inconnu                    → MOYENNE
R6-NOT-DEMONSTRATED-CRIT  non démontré, CVSS ≥ 9     → MOYENNE
R7-NOT-DEMONSTRATED       non démontré               → FAIBLE
R8-NO-SCORE               aucun score                → NON CALCULÉE
```

Deux positions assumées, visibles dans les règles : **R6 ne tombe jamais au plus bas**
(pas de chemin démontré n'est pas pas de risque), et **R8 n'est pas « faible »** (ne pas
savoir n'est pas une bonne nouvelle).

Chaque élément porte `priority_rule` et `priority_inputs` : la priorité est
**contestable**, donc utilisable.

#### `services/report_validator.py` — 141 lignes

Le garde-fou du texte produit par un modèle : il extrait chaque nombre, version et
identifiant d'un paragraphe et les compare à une fiche de faits typée. Comprend les
formats français et anglais (`1 234,5`, `12 %`). Un chiffre non traçable fait rejeter le
texte.

### 4.4 Les outils — les adaptateurs

#### `tools/http.py` — 223 lignes, **la seule porte réseau**

Aucun autre fichier ne peut importer `httpx`. Cinq comportements :

- **les échecs attendus sont des valeurs**, pas des exceptions : un 429 renvoie un
  `HttpResult` avec son issue ;
- **les réessais vivent ici et nulle part ailleurs**, avec `Retry-After` honoré mais
  **plafonné à 30 s** (un serveur ne doit pas pouvoir geler un scan) ;
- **taille de réponse bornée** : au-delà, le corps est abandonné sans être analysé ;
- **aucune redirection vers un autre hôte** : elle pourrait envoyer une clé ailleurs ;
- **mode hors ligne** : un vrai mode, pas une erreur.

#### `tools/osv.py` — 240 lignes

Le connecteur principal. Deux étapes, parce que c'est ainsi que l'API fonctionne :
`querybatch` interroge plusieurs paquets en une requête et répond avec des
**identifiants seulement** ; il faut ensuite récupérer chaque avis.

Ce que la lecture d'un vrai enregistrement a appris, et que le fichier traite :
`ecosystem: "PyPI"` à normaliser, le PURL d'un avis **sans version** à ne pas confondre
avec celui du SBOM, les vecteurs CVSS sans note, et le champ **`withdrawn`** — un avis
retiré n'est pas une vulnérabilité.

#### `tools/nvd.py` — 173 lignes

Complète OSV avec la notation officielle du NIST et les correspondances CPE.
Contrainte décisive : **5 requêtes par 30 secondes sans clé**. L'enrichissement est donc
désactivé par défaut, plafonné, et **jamais bloquant**.

`merge_scores()` **n'écrase jamais** la note d'OSV : les deux sources coexistent, et le
rapport montre d'où vient chaque note.

#### `tools/lockfiles.py` — 182 lignes

Lit quatre formats. Deux règles qui ne plient pas :

- une version **non épinglée reste inconnue** — `>=2.0` n'est pas une version, et en
  deviner une créerait un faux négatif ;
- un fichier sans relation de dépendance **ne produit aucune arête** : le SBOM dit que
  le graphe est inconnu plutôt que de prétendre que tout est direct.

#### `tools/python_imports.py` — 67 lignes

Lit les imports du projet analysé par arbre syntaxique. **Le code n'est jamais exécuté
ni importé** : chaque fichier est lu comme du texte, et un fichier qui ne compile pas est
signalé, pas lancé. Les dossiers `.venv`, `site-packages`, `node_modules` sont ignorés :
ils contiennent le code d'autres projets.

### 4.5 L'orchestration — le graphe

#### `orchestration/state.py` — 196 lignes

L'état partagé et **les réducteurs**. Le choix des réducteurs décide de l'exactitude de
tous les chiffres :

| Donnée | Réducteur | Conséquence |
|---|---|---|
| `findings`, `remediation_items` | **fusion par clé** | un résultat réécrit remplace l'ancien |
| `events`, `errors` | concaténation | une trace est une histoire |
| `counters` | somme par clé | les tâches parallèles s'additionnent |

Le contre-exemple est éclairant : avec une liste, un scan repris compterait deux fois
chaque analyse, et tous les pourcentages seraient faux sans qu'aucune erreur n'apparaisse.

Détail technique important : la clé est une **chaîne** `"CVE-xxx|pkg:pypi/y@1.0"` et non
un tuple, parce qu'un tuple n'est pas une clé valide en JSON et ne survivrait pas aux
points de reprise.

Ce fichier **n'importe pas LangGraph** : les réducteurs sont des fonctions Python
ordinaires, testables sans la bibliothèque.

#### `orchestration/routing.py` — 300 lignes

**Toutes les décisions du graphe**, en fonctions pures. Cinq routeurs et quatre
planificateurs de parallélisme.

La partie la plus importante est la parade au **piège du fan-out vide** :

```python
@dataclass(frozen=True)
class FanOut:
    node: str   # le nœud exécuté par chaque tâche
    join: str   # le nœud qui suit, MÊME avec zéro tâche
    items: tuple[...]
```

Un plan **ne peut pas exister** sans nommer son nœud de jointure. Sans cette parade, un
routeur qui ne distribue rien laisse le nœud suivant inexécuté et le graphe s'arrête en
silence, sans erreur.

#### `orchestration/graph.py` — 201 lignes, **seul fichier qui importe LangGraph**

Il ne contient **aucune décision** : il traduit en arêtes ce que `routing.py` a décidé.
C'est ce qui permet de tester toute la logique sans la bibliothèque, et de changer un
jour de cadriciel sans toucher au métier.

Contrainte apprise au câblage, écrite en commentaire : un nœud atteint par `Send` **ne
reçoit que sa charge utile**, jamais l'état complet. Les tâches doivent donc être
autonomes.

#### `orchestration/errors.py` — 202 lignes

L'isolement des échecs et le calcul du statut final.

- `isolated_node()` enveloppe une tâche parallèle : un échec produit un `UNKNOWN` avec
  la mention « analysis error » et un `NodeError` ; **les autres tâches finissent**.
- `sequential_node()` **ne capte rien, volontairement** : une étape qui n'a pas tourné ne
  doit pas être suivie d'étapes qui font comme si.
- `final_status()` applique la règle déterministe, et `partial_reasons()` renvoie des
  **codes** (`SOURCE_FAILED`, `SBOM_NOT_COMPLETE`, …) et non des phrases, pour que
  l'interface anglaise et le rapport français écrivent chacun leurs mots.

Nuance fine : un `UNKNOWN` dû à une panne est distingué d'un `UNKNOWN` dû à un manque de
données. Les mélanger fausserait la mesure.

#### `orchestration/serde.py` — 116 lignes

L'allow-list du sérialiseur, **générée** par introspection des modules de contrats
(71 types), jamais écrite à la main.

Ce qu'une mesure a révélé : en mode strict **sans** allow-list, un contrat relu depuis un
point de reprise revient en **dictionnaire ordinaire, silencieusement**. Un nœud
recevrait un dictionnaire là où il attend une `Vulnerability`.

### 4.6 La restitution

#### `reporting/cyclonedx.py` — 176 lignes

Le SBOM au format standard. Trois choses qu'une liste plate ne porte pas : le **graphe
de dépendances**, les **vulnérabilités avec leur notation**, et l'**état VEX** — qui
n'est **jamais** `not_affected`, via `to_vex_state()`.

Le document est **déterministe** : numéro de série dérivé du contenu, jamais aléatoire.

#### `reporting/html_report.py` — 335 lignes

Le rapport produit à chaque scan : 7 sections, 4 figures, en français. Tout contenu
externe passe par `esc()` : un texte d'avis ne peut pas injecter de balise.

#### `reporting/charts.py` — 117 lignes

Les figures en SVG, sans bibliothèque de tracé. Deux règles : **aucun vert** dans une
figure de sécurité, et **chaque barre porte sa valeur en texte** — la figure reste
lisible en noir et blanc.

#### `reporting/primitives.py` — 53 lignes, **le fichier à comprendre avant le PDF**

Le **seul** endroit du projet autorisé à construire un paragraphe PDF. Deux fonctions :
`para()` échappe tout — c'est le défaut pour une donnée externe — et `rich()` n'échappe
rien, réservé au balisage écrit en dur dans le code.

Pourquoi une règle aussi stricte, vérifiée par le test d'architecture : ReportLab
interprète un sous-jeu de balises. Un texte d'avis laissé brut permettait d'**embarquer
une image du disque local** dans le document, d'y **créer un lien sortant**, d'**arrêter
la génération** avec une balise mal fermée, et d'**afficher en grand et en rouge un faux
statut rassurant**. Concentrer la construction ici réduit l'audit à un seul fichier.

#### `reporting/pdf_report.py` — 502 lignes

Le document que l'on transmet. Ce qu'il ajoute au HTML : une page de garde, un plan
cliquable, une pagination « Page x sur y », des tableaux plafonnés qui **nomment leur
critère de tri** quand ils tronquent, et un bandeau « COUVERTURE PARTIELLE » répété
**sur chaque page** — une page imprimée seule reste honnête.

Deux fonctions à distinguer : `_story()` construit le contenu, `render()` fait **deux
passes**. La première compte les pages, la seconde écrit le total. Le contenu est
**reconstruit** entre les deux : un objet de mise en page ReportLab garde l'état de sa
dernière pagination, et le rejouer faisait échouer la génération sur certains rapports.

Le document est **déterministe** (`invariant=1`, aucune horloge dans le contenu) : deux
générations sur les mêmes données donnent deux fichiers identiques octet pour octet.

#### `worker/service.py` — 185 lignes

Le pont entre l'interface et l'exécution. `ScanService.start()` lance
`python -m agenticsbom.cli scan` dans un **sous-processus** ; `build_reports()` demande
la régénération des rapports d'un scan existant.

Trois raisons à ce sous-processus, et elles sont vérifiables : Streamlit rejoue son
script à chaque interaction, donc un scan lancé dans ce processus serait relancé ou
interrompu à la moindre action ; un scan doit survivre à un rafraîchissement du
navigateur ; un plantage du scan ne doit pas emporter l'interface.

Deux garde-fous : la commande est construite en **liste** — jamais une chaîne remise à
un interpréteur de commandes — et l'identifiant de scan, qui devient un nom de dossier,
est validé avant tout lancement (`..` et les séparateurs sont refusés). Un échec est une
**valeur de retour**, jamais une exception.

#### `dashboard/main.py` — 493 lignes

Sept pages. Le fichier ne contient aucun client de modèle de langage et **n'exécute
jamais le graphe dans son processus** : il lit les JSON. C'est une règle d'architecture,
vérifiée par un test — le tableau de bord n'a d'ailleurs le droit d'importer qu'un seul
fichier du paquet `worker`, et la couche `reporting` ne lui est pas accessible. Il ne
fabrique donc pas le PDF : il le **demande**.

Les textes externes passent par `st.text` ou `st.code`, jamais `st.markdown`, qui
interpréterait liens et images distantes.

Le thème sombre et sa variante claire sont décrits dans `.streamlit/config.toml`.
Aucune couleur n'est écrite dans une balise — le projet n'en produit pas — et les
seules teintes choisies dans le code sont celles des graphiques, qui suivent le thème
actif via `palette()`. Aucune n'est verte.

#### `cli.py` — 528 lignes, **le câblage**

La classe `RealNodes` implémente les 19 nœuds avec les vrais outils. C'est le fichier à
lire pour voir le pipeline en entier.

Les nœuds de parallélisme sont enveloppés par `isolated_node()` ; les autres non, pour
que leur échec se propage.

Deux commandes : `scan` exécute le pipeline, `report` régénère les rapports à partir
d'un `scan.json` déjà écrit — sans rejouer l'analyse, donc sans changer un seul chiffre.

---

## 5. Où modifier quoi

| Je veux… | Fichier |
|---|---|
| Ajouter une source de vulnérabilités | `tools/`, puis le nœud `a2_enrich` dans `cli.py` |
| Changer une règle de priorité | `services/remediation.py` → `priority()` |
| Ajouter un alias de nom d'import | `services/names.py` → `IMPORT_ALIASES` |
| Supporter un nouveau format de dépendances | `tools/lockfiles.py` → `parse()` et `FILE_PRIORITY` |
| Changer ce qui apparaît dans le rapport HTML | `reporting/html_report.py` → `render()` |
| Changer ce qui apparaît dans le rapport PDF | `reporting/pdf_report.py` → `_story()` |
| Afficher une donnée externe dans le PDF | `reporting/primitives.py` → `para()`, jamais `rich()` |
| Changer les couleurs du tableau de bord | `.streamlit/config.toml`, et `PALETTES` pour les graphiques |
| Ajouter une page au tableau de bord | `dashboard/main.py` → `PAGES` |
| Ajouter un nœud au graphe | `routing.py` (`Node`), puis `graph.py`, puis `cli.py` |
| Ajouter un réglage | `config.py` → `Settings` et `from_env()` |
| Modifier une règle de validation | `schemas.py`, et les tests qui la couvrent |
| Changer le texte du rapport de projet | `scripts/report_content.py` |

---

## 6. Les pièges déjà rencontrés

Ils sont documentés parce qu'ils reviendront.

| Piège | Ce qui s'est passé | Parade |
|---|---|---|
| **Fan-out vide** | Un routeur sans tâche laisse le nœud suivant inexécuté, sans erreur | `FanOut` exige son nœud de jointure |
| **Charge utile de `Send`** | Un nœud parallèle ne voit pas l'état complet | Les tâches sont autonomes |
| **Sérialisation silencieuse** | Sans allow-list, un contrat revient en dictionnaire | Allow-list générée |
| **Alias CVE** | NVD s'interroge par CVE, OSV répond en GHSA | `a2_merge` réécrit les alias |
| **BOM UTF-8** | PowerShell écrit un BOM ; un `.ps1` **sans** BOM casse les accents | `utf-8-sig` à la lecture, BOM obligatoire dans les `.ps1`, vérifié par un test |
| **Point final Windows** | Windows supprime les points finaux : le fichier atterrit ailleurs | Composant refusé |
| **Trojan source** | J'ai collé des caractères invisibles dans le code | Test qui les interdit dans nos sources |
| **CVSS v3.0 ou v3.1 ?** | Le champ `type` d'OSV ne les distingue pas | Version lue dans le vecteur |
| **Graphique sans série** | Un scan hors ligne n'a aucune priorité ; Streamlit refuse une couleur imposée sur un graphique vide, et la page plantait | Préparation des séries isolée en fonction pure, testée |
| **Flowables rejoués** | La seconde passe du PDF réutilisait les objets de la première ; la pagination échouait, et seulement sur certains rapports | Le contenu est reconstruit à chaque passe |

---

## 7. Les tests

8 668 lignes, organisées comme le code.

| Dossier | Tests | Ce qui est vérifié |
|---|---|---|
| `tests/test_schemas.py` | 250 | Les règles des contrats |
| `tests/orchestration/` | 232 | Réducteurs, routeurs, graphe, sérialisation, intégration |
| `tests/security/` | 192 | Texte non fiable, secrets, chemins, fichiers reçus |
| `tests/runtime/` | 120 | Contrats d'exécution et ports |
| `tests/tools/` | 87 | HTTP, OSV, NVD, CVSS |
| `tests/services/` | 77 | SBOM, atteignabilité, remédiation |
| `tests/config/` | 72 | Réglages et secrets |
| `tests/architecture/` | 44 | Règles d'import et interdits |
| `tests/dashboard/` | 64 | Graphiques, thème, et **27 tests qui exécutent l'application** |
| `tests/reporting/` | 56 | CycloneDX, PDF produit et relu, constructeur de paragraphes |
| `tests/worker/` | 41 | Lancement en sous-processus, refus des identifiants dangereux |

Deux fichiers partagés : `tests/helpers.py` (constructeurs d'objets valides) et
`tests/fake_nodes.py` (les 19 nœuds factices, qui permettent d'exécuter le graphe sans
réseau ni modèle).

**Trois tests à montrer si on vous demande de prouver l'honnêteté du système :**

```powershell
pytest tests\architecture -v        # les règles de structure
pytest tests\security -q            # les défenses
pytest tests\orchestration\test_integration.py -v   # les 8 états de scan
```

---

## 8. Les quatre phrases à retenir

1. **Le code décide, le modèle arbitre.** Dans la version livrée, aucun modèle n'est
   appelé : le mode déterministe est complet, pas dégradé.
2. **Les erreurs ne sont pas évitées, elles sont rendues impossibles.** Le statut « non
   affecté » n'existe pas ; une commande dangereuse ne peut pas être construite.
3. **Déprioriser n'est pas écarter.** Aucune alerte n'est supprimée ; elles sont
   ordonnées, et l'ordre est contestable parce que chaque règle est nommée.
4. **Le système dit ce qu'il n'a pas fait.** Statut partiel, sources non interrogées,
   limites de chaque résultat, « non concluant » quand la couverture est incomplète.
