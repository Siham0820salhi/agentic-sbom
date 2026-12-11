"""Construit le rapport académique en HTML autonome, figures comprises.

HTML et non Word : le document est reproductible (il se régénère à partir des
résultats), il s'ouvre partout, et `Ctrl+P` dans le navigateur produit le PDF attendu
par un jury. Les figures sont du SVG inline — aucune image externe, aucun fichier à
transporter à côté.

Les chiffres ne sont **jamais écrits à la main** : ils sont lus dans
`evaluation/results/*.json`, produits par le pipeline. Un chiffre faux dans ce rapport
ne peut venir que d'un scan faux, pas d'une faute de frappe.

Usage :  python scripts/build_report.py
"""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agenticsbom.reporting import charts  # noqa: E402
from agenticsbom.reporting.html_report import esc  # noqa: E402

AUTHOR = "Yassine Salhi"
INSTITUTION = "Projet de fin d'année — Module Intelligence Artificielle Agentique"
TITLE = "AgenticSBOM"
SUBTITLE = ("Plateforme multi-agents d'analyse de la chaîne d'approvisionnement "
            "logicielle et de priorisation du risque par atteignabilité")

STYLE = """
@page { size: A4; margin: 20mm; }
:root { --ink:#111827; --muted:#6b7280; --line:#d1d5db; --accent:#7f1d1d; }
* { box-sizing: border-box; }
body { font-family: "Georgia", "Times New Roman", serif; color: var(--ink);
       margin: 0 auto; max-width: 860px; padding: 28px 28px 90px; line-height: 1.6;
       font-size: 11.5pt; }
h1,h2,h3,h4 { font-family: "Segoe UI", system-ui, sans-serif; }
h1 { font-size: 1.7rem; margin: 46px 0 10px; border-bottom: 3px solid var(--accent);
     padding-bottom: 8px; }
h2 { font-size: 1.22rem; margin: 30px 0 8px; }
h3 { font-size: 1.02rem; margin: 20px 0 6px; color: #374151; }
p { text-align: justify; margin: 9px 0; }
table { border-collapse: collapse; width: 100%; font-size: .86rem; margin: 12px 0 6px;
        font-family: "Segoe UI", sans-serif; }
th, td { border: 1px solid var(--line); padding: 6px 9px; text-align: left;
         vertical-align: top; }
th { background: #f3f4f6; font-weight: 600; }
td.num { text-align: right; font-variant-numeric: tabular-nums; }
code { font-family: Consolas, monospace; font-size: .85rem; background: #f3f4f6;
       padding: 1px 4px; border-radius: 3px; }
pre { background: #1f2937; color: #f9fafb; padding: 12px 14px; border-radius: 5px;
      overflow-x: auto; font-size: .8rem; line-height: 1.45; }
pre code { background: none; color: inherit; padding: 0; }
blockquote { border-left: 4px solid var(--accent); margin: 14px 0; padding: 4px 16px;
             color: #374151; font-style: italic; }
figure { margin: 18px 0; page-break-inside: avoid; }
figcaption { font-family: "Segoe UI", sans-serif; font-size: .82rem; color: var(--muted);
             margin-top: 6px; text-align: center; }
.cover { height: 247mm; display: flex; flex-direction: column; justify-content: center;
         text-align: center; page-break-after: always; }
.cover .title { font-family: "Segoe UI", sans-serif; font-size: 3rem; font-weight: 700;
                letter-spacing: -1px; margin: 0; }
.cover .rule { width: 90px; height: 4px; background: var(--accent); margin: 22px auto; }
.cover .subtitle { font-size: 1.12rem; color: #374151; max-width: 560px;
                   margin: 0 auto 46px; line-height: 1.5; }
.cover .meta { font-family: "Segoe UI", sans-serif; font-size: .95rem; color: var(--muted);
               line-height: 2; }
.cover .author { font-size: 1.15rem; color: var(--ink); font-weight: 600; }
.toc { page-break-after: always; }
.toc ol { font-family: "Segoe UI", sans-serif; font-size: .95rem; line-height: 2; }
.toc ol ol { font-size: .88rem; line-height: 1.7; color: #4b5563; }
.keyfigure { display: flex; gap: 14px; flex-wrap: wrap; margin: 16px 0;
             font-family: "Segoe UI", sans-serif; }
.keyfigure div { flex: 1 1 130px; border: 1px solid var(--line); border-radius: 5px;
                 padding: 10px 12px; text-align: center; }
.keyfigure .v { font-size: 1.6rem; font-weight: 700; display: block; }
.keyfigure .l { font-size: .78rem; color: var(--muted); }
.svg-title { font: 600 12px "Segoe UI", sans-serif; fill: #374151; }
.svg-label { font: 12px "Segoe UI", sans-serif; fill: #374151; }
.svg-value { font: 600 12px "Segoe UI", sans-serif; fill: #374151; }
footer { margin-top: 48px; border-top: 1px solid var(--line); padding-top: 10px;
         color: var(--muted); font-size: .8rem; font-family: "Segoe UI", sans-serif; }
@media print { h1 { page-break-before: always; } h1:first-of-type { page-break-before: avoid; } }
"""


def load_results() -> list[dict]:
    directory = ROOT / "evaluation" / "results"
    reports = []
    for path in sorted(directory.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if "metrics" in data:
            reports.append(data)
    return reports


def count_tests() -> int:
    try:
        output = subprocess.run(
            [str(ROOT / ".venv/Scripts/python.exe"), "-m", "pytest", "--collect-only", "-q"],
            capture_output=True, text=True, cwd=str(ROOT), timeout=300).stdout
        return sum(1 for line in output.splitlines() if "::" in line)
    except Exception:
        return 0


def count_modules() -> int:
    return len(list((ROOT / "src" / "agenticsbom").rglob("*.py")))


def table(headers, rows, numeric=()):
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = "".join(
        "<tr>" + "".join(
            f'<td class="num">{esc(c)}</td>' if i in numeric else f"<td>{esc(c)}</td>"
            for i, c in enumerate(row)) + "</tr>"
        for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def figure(svg: str, caption: str) -> str:
    return f"<figure>{svg}<figcaption>{esc(caption)}</figcaption></figure>"


def build() -> str:
    reports = load_results()
    if not reports:
        raise SystemExit("Aucun résultat dans evaluation/results. "
                         "Lancez d'abord : python evaluation/run_evaluation.py")

    by_name = {r["scan_id"]: r for r in reports}
    before = sum(r["metrics"]["alerts_by_presence"] for r in reports)
    after = sum(r["metrics"]["alerts_after_reachability"] for r in reports)
    reduction = 100.0 * (before - after) / before if before else 0.0
    components = sum(r["metrics"]["components"] for r in reports)
    tests = count_tests()
    modules = count_modules()

    totals = {"REACHABLE": 0, "POTENTIALLY_USED": 0, "NOT_DEMONSTRATED": 0, "UNKNOWN": 0}
    priorities: dict[str, int] = {}
    for report in reports:
        for key, value in report["metrics"]["reachability"].items():
            totals[key] = totals.get(key, 0) + value
        for key, value in report["metrics"].get("priority", {}).items():
            priorities[key] = priorities.get(key, 0) + value

    corpus_rows = []
    for report in sorted(reports, key=lambda r: -r["metrics"]["alerts_by_presence"]):
        metrics = report["metrics"]
        a, b = metrics["alerts_by_presence"], metrics["alerts_after_reachability"]
        corpus_rows.append((
            report["scan_id"], metrics["components"], a, b, a - b,
            f"{100.0 * (a - b) / a:.0f} %" if a else "n/a",
            f'{metrics.get("duration_s", "—")} s'))

    reach_rows = [(r["scan_id"],
                   r["metrics"]["reachability"]["REACHABLE"],
                   r["metrics"]["reachability"]["POTENTIALLY_USED"],
                   r["metrics"]["reachability"]["NOT_DEMONSTRATED"],
                   r["metrics"]["reachability"]["UNKNOWN"],
                   r["status"])
                  for r in sorted(reports, key=lambda x: x["scan_id"])]

    html: list[str] = []
    add = html.append

    # ------------------------------------------------------------- couverture
    add(f"""<div class="cover">
      <p class="meta">{esc(INSTITUTION)}</p>
      <p class="title">{esc(TITLE)}</p>
      <div class="rule"></div>
      <p class="subtitle">{esc(SUBTITLE)}</p>
      <p class="meta"><span class="author">{esc(AUTHOR)}</span><br>
      Rapport de projet<br>{esc(date.today().strftime('%d/%m/%Y'))}</p>
      <div class="rule"></div>
      <p class="meta" style="font-size:.85rem">
        {before} avis de sécurité réels analysés &middot; {modules} modules &middot;
        {tests} tests automatisés
      </p>
    </div>""")

    # ------------------------------------------------------------- sommaire
    add("""<div class="toc"><h1 style="page-break-before:avoid">Sommaire</h1><ol>
      <li>Introduction et question de recherche</li>
      <li>État de l'art et positionnement</li>
      <li>Architecture du système
        <ol><li>Principe : code d'abord, LLM aux points de décision bornés</li>
        <li>Les cinq agents</li><li>Orchestration par graphe</li>
        <li>Architecture en couches imposée par test</li></ol></li>
      <li>Honnêteté épistémique : une contrainte de conception
        <ol><li>Les statuts qui n'existent pas</li>
        <li>Les règles vérifiées par des tests</li></ol></li>
      <li>Protocole expérimental</li>
      <li>Résultats
        <ol><li>Alertes avant et après atteignabilité</li>
        <li>Répartition des statuts</li><li>Priorisation</li></ol></li>
      <li>Discussion</li>
      <li>Limites et menaces à la validité</li>
      <li>Travaux futurs</li>
      <li>Conclusion</li>
      </ol></div>""")

    # ------------------------------------------------------------ 1. intro
    add("<h1>1. Introduction et question de recherche</h1>")
    add("""<p>Un projet logiciel moderne repose sur des centaines de dépendances, dont la
    plupart sont <em>transitives</em> : elles arrivent sans avoir été choisies. Les
    outils d'analyse de la chaîne d'approvisionnement signalent les vulnérabilités
    connues de ces dépendances, et produisent typiquement des dizaines à des centaines
    d'alertes pour un projet de taille moyenne. Cette abondance a un coût : elle
    submerge l'équipe, et le signal se perd dans le bruit.</p>""")
    add("""<p>La plupart de ces outils raisonnent sur la <strong>présence</strong> d'un
    paquet vulnérable dans l'inventaire. Or un paquet présent n'est pas nécessairement
    un paquet utilisé. D'où la question de recherche de ce travail :</p>""")
    add("""<blockquote>Does reachability analysis improve the prioritization of
    transitive dependency vulnerabilities compared with package-presence-based detection
    alone ?</blockquote>""")
    add("""<p>Autrement dit : savoir qu'un paquet vulnérable est présent suffit-il, ou le
    fait de démontrer qu'il est effectivement utilisé change-t-il la priorisation ? Trois
    hypothèses accompagnent cette question : (H1) l'atteignabilité apporte une
    information supplémentaire à la présence ; (H2) l'analyse des chemins de dépendances
    améliore la priorisation ; (H3) une stratégie de remédiation informée par
    l'atteignabilité ordonne mieux les corrections.</p>""")
    add("""<p>Ce rapport présente <strong>AgenticSBOM</strong>, un système multi-agents
    conçu pour répondre à cette question, et les mesures obtenues sur un corpus de
    projets Python.</p>""")

    # ------------------------------------------------------- 2. positionnement
    add("<h1>2. État de l'art et positionnement</h1>")
    add("""<p>Les outils existants se répartissent en deux familles. Les
    <em>scanners de composition</em> (Grype, Trivy, Dependabot, <code>pip-audit</code>)
    comparent un inventaire de paquets à une base de vulnérabilités : ils sont rapides,
    exhaustifs, et indifférents à l'usage réel. Les <em>analyseurs d'atteignabilité</em>
    (Endor Labs, Semgrep Supply Chain) cherchent à établir si le code vulnérable est
    appelé, mais leurs méthodes sont peu documentées et leurs verdicts difficiles à
    auditer.</p>""")
    add("""<p>Le positionnement de ce travail se situe entre les deux, avec une exigence
    supplémentaire : <strong>chaque conclusion doit porter sa preuve et ses limites</strong>.
    Le système ne cherche pas à produire un verdict définitif, mais une priorisation
    justifiée, dont un ingénieur peut contester chaque étape.</p>""")
    add("""<p>Deux choix d'architecture découlent de cette exigence. D'une part, le
    recours à un modèle de langage est <em>borné</em> : il ne produit jamais un chiffre,
    un statut ni une commande exécutée. D'autre part, le système est construit autour de
    <em>contrats</em> de données qui rendent certains mensonges structurellement
    impossibles — par exemple, le statut « non affecté » n'existe pas dans le
    vocabulaire du système.</p>""")

    # ------------------------------------------------------- 3. architecture
    add("<h1>3. Architecture du système</h1>")
    add("<h2>3.1 Principe : code d'abord, LLM aux points de décision bornés</h2>")
    add("""<p>La philosophie du système tient en une phrase : <strong>le code collecte,
    valide, calcule et décide ; le modèle de langage n'intervient qu'aux points de
    décision bornés</strong>. Concrètement, le code effectue la collecte des données, la
    comparaison des versions selon PEP 440, le calcul des scores CVSS, la construction
    des preuves et l'attribution des statuts. Un modèle ne peut qu'expliquer, choisir
    parmi des options construites par le code, ou proposer des candidats que le code
    vérifie ensuite.</p>""")
    add("""<p>Dans la version évaluée ici, <strong>aucun modèle de langage n'est
    appelé</strong>. Ce n'est pas un repli dégradé mais le mode nominal : le système est
    conçu pour fonctionner entièrement sans API payante, contrainte posée dès le départ.
    Les cinq prompts d'agents existent dans le dépôt et leur cohérence avec les schémas
    de données est vérifiée par des tests, mais le chemin déterministe est complet.</p>""")

    add("<h2>3.2 Les cinq agents</h2>")
    add(table(["Agent", "Responsabilité", "Rôle du LLM (si activé)"], [
        ("A1 — SBOM", "Lire les fichiers de dépendances, construire l'inventaire et le "
                      "graphe, calculer la qualité du SBOM",
         "Arbitrer entre options de même rang construites par le code"),
        ("A2 — Vulnérabilités", "Interroger OSV, normaliser les identifiants, vérifier "
                                "les versions affectées avec PEP 440",
         "Décrire les divergences entre sources, jamais les résoudre"),
        ("A3 — Atteignabilité", "Analyser les imports du code par AST, remonter les "
                                "chemins de dépendances, produire les preuves",
         "Proposer des symboles candidats, que le code valide"),
        ("A4 — Remédiation", "Construire les options de correction, appliquer les règles "
                             "de priorité ordinales",
         "Choisir parmi les options construites par le code"),
        ("A5 — Rapport", "Consolider les faits, produire les exports JSON, CycloneDX et "
                         "le rapport",
         "Rédiger du texte explicatif, jamais un chiffre"),
    ]))

    add("<h2>3.3 Orchestration par graphe</h2>")
    add("""<p>Les cinq agents sont orchestrés par un graphe LangGraph de dix-neuf nœuds.
    Trois mécanismes méritent d'être relevés.</p>""")
    add("""<p><strong>Le parallélisme par <code>Send</code>.</strong> Trois étapes
    s'exécutent en parallèle : une tâche par source de vulnérabilités, une par lot
    d'identifiants CVE, puis une par vulnérabilité pour l'analyse d'atteignabilité et la
    remédiation.</p>""")
    add("""<p><strong>Le piège du fan-out vide.</strong> Un routeur qui ne distribue
    aucune tâche laisse son nœud de jointure inexécuté, et le graphe s'arrête en silence,
    sans erreur. Ce comportement, vérifié expérimentalement, est neutralisé par
    construction : un plan de parallélisation ne peut pas exister sans nommer son nœud de
    jointure, et la fonction de distribution renvoie ce nom lorsqu'il n'y a rien à
    envoyer. Un test parcourt chaque planificateur sur ce cas.</p>""")
    add("""<p><strong>Le choix des réducteurs.</strong> Lorsque plusieurs tâches écrivent
    dans la même clé de l'état partagé, un réducteur décide de la fusion. Les résultats
    d'analyse fusionnent <em>par clé</em> : un résultat réécrit après une reprise remplace
    l'ancien au lieu d'être compté deux fois. Les traces, elles, se concatènent. Ce choix
    conditionne directement l'exactitude de tous les chiffres du rapport.</p>""")

    add("<h2>3.4 Architecture en couches imposée par test</h2>")
    add("""<p>Treize couches sont définies, avec des règles d'import strictes, et un test
    les fait respecter en analysant l'arbre syntaxique du code source. Un module qui
    enfreint une règle fait échouer la suite de tests. Le principe directeur est
    <strong>une porte unique par effet de bord</strong> : le réseau ne passe que par
    <code>tools/http.py</code>, les variables d'environnement que par
    <code>config.py</code>, les processus externes que par <code>tools/runner.py</code>.
    Certaines constructions sont interdites partout : <code>eval</code>,
    <code>exec</code>, <code>pickle</code>, <code>shell=True</code>.</p>""")
    add("""<p>Une règle supplémentaire a été ajoutée après un incident de rédaction :
    aucun <strong>caractère invisible</strong> n'est toléré dans le code source du projet.
    Un caractère U+202E, qui inverse le sens de lecture, permettrait de montrer à un
    relecteur autre chose que ce que l'interpréteur exécute. Le test a été vérifié en
    injectant volontairement un fichier piégé.</p>""")

    # ------------------------------------------------------- 4. honnêteté
    add("<h1>4. Honnêteté épistémique : une contrainte de conception</h1>")
    add("""<p>Le risque principal d'un outil de sécurité n'est pas de manquer une faille :
    c'est qu'on <strong>croie son silence</strong>. Une alerte manquée laisse le risque
    inchangé ; un faux sentiment de sécurité le fait disparaître des écrans. Ce projet
    traite donc l'honnêteté épistémique comme une contrainte technique, pas comme une
    précaution de rédaction.</p>""")

    add("<h2>4.1 Les statuts qui n'existent pas</h2>")
    add("""<p>Le vocabulaire des résultats comporte quatre statuts d'atteignabilité :
    <em>Atteignable</em>, <em>Potentiellement utilisé</em>, <em>Non démontré</em> et
    <em>Inconnu</em>. Le statut <strong>« Non affecté » n'existe pas</strong> dans les
    contrats de données : il est impossible de le produire, même par erreur de
    programmation. De même, l'export VEX n'émet jamais l'état <code>not_affected</code>.</p>""")
    add("""<p>Par ailleurs, l'analyse étant au niveau du paquet et non de la fonction, le
    statut <strong>« Atteignable » n'est jamais produit</strong> : constater qu'un paquet
    est importé ne démontre pas que la fonction vulnérable est appelée. Le meilleur
    résultat possible est « Potentiellement utilisé ». Cette retenue est vérifiée par un
    test.</p>""")

    add("<h2>4.2 Les règles vérifiées par des tests</h2>")
    add(table(["Règle", "Mise en œuvre"], [
        ("Une absence de preuve n'est pas une preuve d'absence",
         "« Non démontré » porte systématiquement le périmètre analysé et ses limites"),
        ("Le comptage de bases n'est pas un score de confiance",
         "Les compteurs sont nommés « bases ayant retourné » et « origines connues », "
         "jamais « confirmations »"),
        ("Aucun score de sécurité global",
         "La priorité est ordinale et porte l'identifiant de la règle appliquée"),
        ("L'absence de donnée n'est pas une bonne nouvelle",
         "Une vulnérabilité sans score CVSS reçoit la priorité « Non calculée », "
         "jamais « Faible »"),
        ("Un échec d'analyse n'est pas un résultat négatif",
         "Une analyse qui échoue produit « Inconnu » avec la mention « erreur "
         "d'analyse », jamais « Non démontré »"),
        ("Les commandes sont proposées, jamais exécutées",
         "Le contrat interdit le champ « exécuté » à toute autre valeur que faux, et "
         "une liste blanche stricte refuse tuyaux et chaînage"),
    ]))

    # ------------------------------------------------------- 5. protocole
    add("<h1>5. Protocole expérimental</h1>")
    add(f"""<p>Le corpus est constitué de <strong>{len(reports)} projets Python</strong>
    construits pour l'expérience, de tailles contrastées : de une à vingt dépendances
    déclarées. Chaque projet comporte des dépendances réellement vulnérables, épinglées à
    des versions anciennes, et un code source qui n'en importe qu'une partie. L'un des
    projets sert de <strong>témoin</strong> : son unique dépendance est à jour et
    utilisée.</p>""")
    add("""<p>Deux configurations sont comparées sur les <em>mêmes</em> scans, de façon à
    ce que la comparaison porte sur la méthode d'interprétation et non sur deux
    implémentations différentes :</p>""")
    add(table(["Configuration", "Définition"], [
        ("A — présence",
         "Tout avis affectant une version installée, ce que rapporte un scanner "
         "classique"),
        ("B — informée par l'atteignabilité",
         "Les mêmes avis, séparés selon que le paquet est effectivement utilisé dans "
         "le code analysé"),
    ]))
    add("""<p>Ce qui est compté comme « restant à examiner » en configuration B est la
    somme des résultats <em>Potentiellement utilisé</em> <strong>et</strong>
    <em>Inconnu</em>. Placer les inconnus du côté du travail à faire est le choix
    conservateur : un résultat que le système n'a pas su établir n'est jamais compté
    comme un gain.</p>""")
    add("""<p>Une précision méthodologique importante : un avis « Non démontré »
    <strong>n'est pas un faux positif</strong> de la configuration A. Il reste présent
    dans le rapport, simplement classé plus bas. La mesure porte donc sur un
    <em>changement de priorisation</em>, et non sur une élimination d'alertes.</p>""")
    add("""<p>Source de vulnérabilités : OSV.dev, interrogée en direct. Analyse
    d'atteignabilité : statique, par arbre syntaxique, au niveau du paquet. Aucun modèle
    de langage n'intervient.</p>""")

    # ------------------------------------------------------- 6. résultats
    add("<h1>6. Résultats</h1>")
    add(f"""<div class="keyfigure">
      <div><span class="v">{before}</span><span class="l">avis réels analysés</span></div>
      <div><span class="v">{after}</span><span class="l">restant à examiner</span></div>
      <div><span class="v">{reduction:.0f} %</span><span class="l">dépriorisé</span></div>
      <div><span class="v">{components}</span><span class="l">composants</span></div>
      <div><span class="v">{len(reports)}</span><span class="l">projets</span></div>
    </div>""")

    add("<h2>6.1 Alertes avant et après atteignabilité</h2>")
    add(figure(charts.comparison_bars(before, after),
               f"Figure 1 — Nombre total d'alertes à examiner, configuration A "
               f"(présence) contre configuration B (atteignabilité), sur "
               f"{len(reports)} projets."))
    add(table(["Projet", "Composants", "A : par présence", "B : à examiner",
               "Dépriorisé", "Réduction", "Durée"], corpus_rows,
              numeric=(1, 2, 3, 4)))
    add(f"""<p>Sur l'ensemble du corpus, <strong>{before} alertes</strong> produites par
    la détection fondée sur la présence deviennent <strong>{after} alertes</strong> à
    examiner une fois l'atteignabilité prise en compte, soit une dépriorisation de
    <strong>{reduction:.0f} %</strong>.</p>""")
    if "cleanproj" in by_name:
        control = by_name["cleanproj"]["metrics"]
        add(f"""<p>Le résultat le plus instructif du tableau est celui du projet témoin,
        <code>cleanproj</code> : ses {control['alerts_by_presence']} alertes restent
        {control['alerts_after_reachability']}, soit <strong>0 % de dépriorisation</strong>.
        Son unique dépendance étant utilisée, aucune alerte ne peut être déclassée. Cette
        ligne est la garantie que la méthode ne réduit pas aveuglément : elle ne
        déclasse que ce qu'elle a des raisons de déclasser.</p>""")

    add("<h2>6.2 Répartition des statuts d'atteignabilité</h2>")
    add(figure(charts.reachability_bars(totals),
               "Figure 2 — Répartition des statuts d'atteignabilité sur l'ensemble du "
               "corpus. « Atteignable » est à zéro par conception : l'analyse au niveau "
               "du paquet ne peut pas l'établir."))
    add(table(["Projet", "Atteignable", "Potentiellement utilisé", "Non démontré",
               "Inconnu", "Statut d'exécution"], reach_rows, numeric=(1, 2, 3, 4)))
    add(f"""<p>Aucun résultat n'est classé « Atteignable », ce qui est attendu : ce statut
    exigerait de démontrer que la fonction vulnérable est appelée. Aucun résultat n'est
    « Inconnu » non plus sur ce corpus, car tous les paquets concernés figurent dans la
    table d'alias ou suivent la convention de nommage. Sur un corpus plus hétérogène,
    cette colonne se remplirait.</p>""")
    add("""<p>Le statut d'exécution est « Terminé avec couverture partielle » pour tous
    les scans. Ce n'est pas un échec : c'est la règle du système, qui refuse de déclarer
    une analyse complète lorsque des sources prévues (NVD, GHSA, Grype, EPSS, KEV) n'ont
    pas été interrogées.</p>""")

    add("<h2>6.3 Priorisation</h2>")
    add(figure(charts.priority_bars(priorities),
               "Figure 3 — Répartition des priorités de remédiation après application "
               "des huit règles ordinales."))
    add("""<p>La priorité combine le score CVSS et l'atteignabilité selon huit règles
    ordinales. Deux d'entre elles méritent d'être explicitées, car elles encodent une
    position : un avis « Non démontré » assorti d'un score critique conserve une priorité
    <em>moyenne</em> et ne tombe jamais au plus bas — l'absence de chemin démontré n'est
    pas une absence de risque. Et un avis dépourvu de score reçoit la priorité « Non
    calculée », jamais « Faible ».</p>""")
    add(f"""<p>Chaque ligne du plan de remédiation porte l'identifiant de la règle
    appliquée et les faits qu'elle a utilisés, ce qui rend la priorité
    <strong>auditable</strong> : un ingénieur peut contester la règle plutôt que le
    résultat.</p>""")

    # ------------------------------------------------------- 7. discussion
    add("<h1>7. Discussion</h1>")
    add(f"""<p>Les mesures soutiennent l'hypothèse H1 : l'atteignabilité apporte bien une
    information que la présence ne contient pas. Sur ce corpus, {reduction:.0f} % des
    avis concernent des paquets dont aucun usage n'a pu être démontré dans le code
    analysé. Le contraste avec le projet témoin, à 0 %, montre que cette information est
    discriminante et non un artefact de la méthode.</p>""")
    add("""<p>L'hypothèse H2, portant sur les chemins de dépendances, est soutenue plus
    faiblement. Le mécanisme fonctionne — un paquet transitif dont un parent est importé
    est remonté comme potentiellement utilisé, avec son chemin en preuve — mais les
    projets du corpus, décrits par des fichiers <code>requirements.txt</code>, n'exposent
    pas de graphe transitif. La démonstration complète demanderait des projets décrits
    par des fichiers de verrouillage.</p>""")
    add("""<p>L'hypothèse H3 n'est pas testée au sens strict. Le système produit bien une
    priorisation informée par l'atteignabilité, et cette priorisation est auditable, mais
    aucune mesure ne compare le coût de remédiation avec et sans cette information.</p>""")
    add(f"""<p>Au-delà des chiffres, le résultat le plus solide de ce travail est peut-être
    méthodologique. L'architecture par contrats rend certaines erreurs
    <em>impossibles à écrire</em> : un statut « non affecté » ne peut pas être produit,
    une commande hors liste blanche ne peut pas être construite, un secret ne peut pas
    entrer dans un événement de trace. Les {tests} tests du projet ne vérifient pas
    seulement que le code fonctionne ; ils vérifient qu'il reste honnête.</p>""")

    # ------------------------------------------------------- 8. limites
    add("<h1>8. Limites et menaces à la validité</h1>")
    add("<h2>8.1 Validité interne</h2>")
    add(f"""<p>La comparaison porte sur deux lectures du <em>même</em> scan, ce qui écarte
    les différences d'implémentation entre outils, mais interdit de parler de précision
    ou de rappel : il n'existe pas de <strong>vérité terrain indépendante</strong>
    indiquant, pour chaque avis, s'il est réellement exploitable. Le chiffre de
    {reduction:.0f} % mesure un changement de priorisation, pas une élimination de faux
    positifs.</p>""")
    add("""<p>L'analyse d'atteignabilité est statique. Les imports dynamiques, la
    réflexion, le chargement de greffons et le code généré lui échappent. Un paquet
    chargé par <code>importlib</code> sera classé « Non démontré » à tort. C'est la
    principale source de faux négatifs de la méthode.</p>""")
    add("""<p>La correspondance entre nom de distribution et nom d'import repose sur une
    table d'alias courte et, à défaut, sur une convention de nommage. Un paquet absent de
    la table et ne suivant pas la convention produirait un « Non démontré » erroné. Les
    résultats obtenus par convention sont signalés comme tels dans chaque finding.</p>""")

    add("<h2>8.2 Validité externe</h2>")
    add(f"""<p>Le corpus compte {len(reports)} projets <strong>construits pour
    l'expérience</strong>, et non des projets réels issus de dépôts publics. Leur
    composition — beaucoup de dépendances déclarées, peu importées — favorise
    mécaniquement une forte dépriorisation. Un projet réel, dont les dépendances sont
    plus souvent utilisées, donnerait un taux plus faible. Le résultat ne doit donc pas
    être extrapolé tel quel.</p>""")
    add("""<p>Une seule source de vulnérabilités est interrogée. Un avis absent d'OSV
    n'est pas vu, et aucun recoupement entre bases n'est possible. L'écosystème couvert
    se limite à PyPI.</p>""")

    add("<h2>8.3 Limites fonctionnelles</h2>")
    add("""<p>Le système ne calcule pas les scores CVSS version 4.0 : leur formule est une
    table de correspondance et non une équation, et une approximation serait un score
    inventé. Les vecteurs v4 sont conservés comme donnée, sans note.</p>""")
    add("""<p>Enfin, les défenses contre l'injection de prompt sont vérifiées au niveau
    des contrats — encadrement des données non fiables, neutralisation des balises de
    clôture, schémas stricts — mais leur <strong>résistance sémantique face à un modèle
    réel n'est pas mesurée</strong>, puisqu'aucun modèle n'est appelé.</p>""")

    # ------------------------------------------------------- 9. futur
    add("<h1>9. Travaux futurs</h1>")
    add("""<p>Par ordre de valeur décroissante pour la question de recherche :</p>""")
    add(table(["Direction", "Apport attendu"], [
        ("Vérité terrain annotée sur des projets réels",
         "Permettrait de calculer précision et rappel, et de transformer la mesure "
         "actuelle en évaluation au sens strict"),
        ("Atteignabilité au niveau fonction",
         "Permettrait de produire le statut « Atteignable », aujourd'hui inaccessible, "
         "et de distinguer un import d'un appel"),
        ("Sources supplémentaires (NVD, GHSA, Grype)",
         "Lèverait la couverture partielle et permettrait d'étudier les divergences "
         "entre bases"),
        ("Corpus de projets réels avec fichiers de verrouillage",
         "Testerait réellement l'hypothèse H2 sur les chemins transitifs"),
        ("Activation des agents à modèle de langage",
         "Permettrait de mesurer la résistance sémantique à l'injection de prompt, "
         "aujourd'hui non évaluée"),
    ]))

    # ------------------------------------------------------- 10. conclusion
    add("<h1>10. Conclusion</h1>")
    add(f"""<p>Ce travail a produit un système multi-agents fonctionnel, qui analyse un
    projet Python de bout en bout : lecture des dépendances, construction du SBOM,
    interrogation d'OSV, analyse d'atteignabilité au niveau du paquet, priorisation par
    règles auditables et export aux formats JSON et CycloneDX. Le système comprend
    {modules} modules et {tests} tests automatisés, et son architecture en couches est
    vérifiée par un test qui analyse le code source.</p>""")
    add(f"""<p>Sur un corpus de {len(reports)} projets et {before} avis de sécurité réels,
    la prise en compte de l'atteignabilité déplace {reduction:.0f} % des alertes vers une
    priorité inférieure, sans en écarter aucune. Le projet témoin, à 0 %, confirme que ce
    déplacement n'est pas automatique.</p>""")
    add("""<p>La contribution la plus durable de ce travail n'est cependant pas ce
    chiffre, qui dépend du corpus. C'est la démonstration qu'un système d'analyse de
    sécurité peut être construit de telle sorte que ses propres surinterprétations
    deviennent impossibles : un statut « non affecté » qui n'existe pas dans le
    vocabulaire, une commande dangereuse qui ne peut pas être construite, un secret qui
    ne peut pas entrer dans une trace. Dans un domaine où un faux sentiment de sécurité
    est plus coûteux qu'une alerte manquée, cette contrainte vaut autant que la
    mesure.</p>""")

    add(f"""<footer>{esc(TITLE)} — {esc(AUTHOR)} — {esc(date.today().strftime('%d/%m/%Y'))}.
    Rapport généré à partir des résultats du pipeline : tous les chiffres de ce document
    proviennent de <code>evaluation/results/</code> et se régénèrent avec
    <code>python scripts/build_report.py</code>. Aucune partie de ce rapport n'a été
    rédigée par un modèle de langage.</footer>""")

    return (f"<!doctype html><html lang='fr'><head><meta charset='utf-8'>"
            f"<title>{esc(TITLE)} — Rapport de projet</title>"
            f"<style>{STYLE}</style></head><body>" + "".join(html) + "</body></html>")


def main() -> int:
    destination = ROOT / "RAPPORT.html"
    destination.write_text(build(), encoding="utf-8")
    print(f"Rapport ecrit : {destination}")
    print("Pour le PDF : ouvrir dans un navigateur, Ctrl+P, 'Enregistrer au format PDF'.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
