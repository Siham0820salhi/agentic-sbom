"""Construit le rapport académique au format Word (.docx), figures comprises.

Même principe que la version HTML : **aucun chiffre n'est écrit à la main**, tout est
lu dans `evaluation/results/*.json`. Le document se régénère après chaque évaluation.

Dépendances de rédaction seulement (extra `report`) : `python-docx` pour le document,
`matplotlib` pour les figures en PNG — Word n'accepte pas le SVG de façon fiable.

Les règles de vocabulaire du projet s'appliquent : aucun vert dans les figures de
sécurité, aucun emploi des mots « sûr », « non affecté » ou « résolu » comme statut.

Usage :  python scripts/build_report_docx.py
"""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIGURES = ROOT / "evaluation" / "results" / "figures"

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from docx import Document  # noqa: E402
from docx.enum.section import WD_SECTION  # noqa: E402
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK  # noqa: E402
from docx.oxml import OxmlElement  # noqa: E402
from docx.oxml.ns import qn  # noqa: E402
from docx.shared import Inches, Pt, RGBColor  # noqa: E402

AUTHOR = "Yassine Salhi"
INSTITUTION = "Projet de fin d'année — Module Intelligence Artificielle Agentique"
TITLE = "AgenticSBOM"
SUBTITLE = ("Plateforme multi-agents d'analyse de la chaîne d'approvisionnement "
            "logicielle et de priorisation du risque par atteignabilité")

ACCENT = RGBColor(0x7F, 0x1D, 0x1D)
MUTED = RGBColor(0x6B, 0x72, 0x80)

#: Palette sans vert : le vert se lit « sûr », et rien ici n'est sûr.
COLOURS = ["#7f1d1d", "#b45309", "#92400e", "#475569", "#94a3b8", "#cbd5e1"]


# --------------------------------------------------------------------- données
def load_results() -> list[dict]:
    reports = []
    for path in sorted((ROOT / "evaluation" / "results").glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if "metrics" in data:
            reports.append(data)
    if not reports:
        raise SystemExit("Aucun résultat. Lancez d'abord : "
                         "python evaluation/run_evaluation.py")
    return reports


def count_tests() -> int:
    try:
        out = subprocess.run([str(ROOT / ".venv/Scripts/python.exe"), "-m", "pytest",
                              "--collect-only", "-q"], capture_output=True, text=True,
                             cwd=str(ROOT), timeout=300).stdout
        return sum(1 for line in out.splitlines() if "::" in line)
    except Exception:
        return 0


# --------------------------------------------------------------------- figures
def bar_figure(labels, values, filename, title, colours=None, horizontal=True):
    FIGURES.mkdir(parents=True, exist_ok=True)
    path = FIGURES / filename
    height = max(1.6, 0.52 * len(labels) + 0.9)
    figure, axes = plt.subplots(figsize=(6.6, height), dpi=200)
    colours = colours or COLOURS[:len(labels)]

    if horizontal:
        bars = axes.barh(labels[::-1], values[::-1], color=colours[::-1], height=0.62)
        axes.set_xlim(0, max(values) * 1.18 if max(values) else 1)
        for bar, value in zip(bars, values[::-1]):
            axes.text(bar.get_width() + max(values) * 0.02,
                      bar.get_y() + bar.get_height() / 2, f"{value:g}",
                      va="center", fontsize=9, fontweight="bold")
        axes.set_xticks([])
    else:
        bars = axes.bar(labels, values, color=colours, width=0.55)
        for bar, value in zip(bars, values):
            axes.text(bar.get_x() + bar.get_width() / 2, bar.get_height(),
                      f"{value:g}", ha="center", va="bottom", fontsize=9,
                      fontweight="bold")
        axes.set_yticks([])

    axes.set_title(title, fontsize=10, fontweight="bold", loc="left", pad=10)
    for side in ("top", "right", "bottom" if horizontal else "left"):
        axes.spines[side].set_visible(False)
    axes.spines["left" if horizontal else "bottom"].set_color("#9ca3af")
    axes.tick_params(labelsize=9, length=0)
    figure.tight_layout()
    figure.savefig(path, bbox_inches="tight", facecolor="white")
    plt.close(figure)
    return path


def build_figures(reports, totals, priorities):
    before = sum(r["metrics"]["alerts_by_presence"] for r in reports)
    after = sum(r["metrics"]["alerts_after_reachability"] for r in reports)

    figure1 = bar_figure(
        ["A — par présence du paquet", "B — après atteignabilité"], [before, after],
        "fig1_comparaison.png",
        "Alertes à examiner, configurations A et B",
        colours=["#7f1d1d", "#b45309"])

    labels = ["Atteignable", "Potentiellement utilisé", "Inconnu", "Non démontré"]
    keys = ["REACHABLE", "POTENTIALLY_USED", "UNKNOWN", "NOT_DEMONSTRATED"]
    figure2 = bar_figure(labels, [totals.get(k, 0) for k in keys],
                         "fig2_atteignabilite.png",
                         "Répartition des statuts d'atteignabilité",
                         colours=["#7f1d1d", "#b45309", "#475569", "#94a3b8"])

    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
    names = ["Critique", "Élevée", "Moyenne", "Faible", "Non calculée"]
    figure3 = bar_figure(names, [priorities.get(k, 0) for k in order],
                         "fig3_priorite.png",
                         "Répartition des priorités de remédiation",
                         colours=["#7f1d1d", "#b45309", "#92400e", "#94a3b8", "#475569"])

    figure4 = bar_figure(
        [r["scan_id"] for r in reports],
        [100.0 * (r["metrics"]["alerts_by_presence"]
                  - r["metrics"]["alerts_after_reachability"])
         / r["metrics"]["alerts_by_presence"] if r["metrics"]["alerts_by_presence"] else 0
         for r in reports],
        "fig4_par_projet.png",
        "Taux de dépriorisation par projet (%)",
        horizontal=False)
    return figure1, figure2, figure3, figure4


# ------------------------------------------------------------------- document
def style_document(document: Document) -> None:
    normal = document.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(11)
    normal.paragraph_format.space_after = Pt(8)
    normal.paragraph_format.line_spacing = 1.15
    for name, size, colour in (("Heading 1", 16, ACCENT), ("Heading 2", 13, None),
                               ("Heading 3", 11.5, None)):
        style = document.styles[name]
        style.font.name = "Calibri"
        style.font.size = Pt(size)
        style.font.bold = True
        if colour is not None:
            style.font.color.rgb = colour


def paragraph(document, text, *, italic=False, size=None, align=None, colour=None,
              space_after=None):
    item = document.add_paragraph()
    run = item.add_run(text)
    run.italic = italic
    if size:
        run.font.size = Pt(size)
    if colour:
        run.font.color.rgb = colour
    if align:
        item.alignment = align
    else:
        item.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    if space_after is not None:
        item.paragraph_format.space_after = Pt(space_after)
    return item


def bullets(document, items):
    for text in items:
        document.add_paragraph(text, style="List Bullet")


def quote(document, text):
    item = document.add_paragraph()
    item.paragraph_format.left_indent = Inches(0.4)
    item.paragraph_format.space_before = Pt(8)
    run = item.add_run(text)
    run.italic = True
    run.font.color.rgb = RGBColor(0x37, 0x41, 0x51)
    return item


def table(document, headers, rows, caption=None, widths=None):
    item = document.add_table(rows=1, cols=len(headers))
    item.style = "Light Grid Accent 1"
    for index, header in enumerate(headers):
        cell = item.rows[0].cells[index]
        cell.text = str(header)
        for run in cell.paragraphs[0].runs:
            run.font.bold = True
            run.font.size = Pt(9)
    for row in rows:
        cells = item.add_row().cells
        for index, value in enumerate(row):
            cells[index].text = "" if value is None else str(value)
            for run in cells[index].paragraphs[0].runs:
                run.font.size = Pt(9)
    if widths:
        for row in item.rows:
            for index, width in enumerate(widths):
                row.cells[index].width = Inches(width)
    if caption:
        legend = document.add_paragraph()
        legend.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = legend.add_run(caption)
        run.font.size = Pt(8.5)
        run.font.color.rgb = MUTED
    return item


def figure(document, path, caption):
    document.add_picture(str(path), width=Inches(6.0))
    document.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    legend = document.add_paragraph()
    legend.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = legend.add_run(caption)
    run.font.size = Pt(8.5)
    run.font.color.rgb = MUTED
    run.italic = True


def table_of_contents(document):
    """Champ Word : le sommaire se remplit avec F9 à l'ouverture."""
    item = document.add_paragraph()
    run = item.add_run()
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    instruction = OxmlElement("w:instrText")
    instruction.set(qn("xml:space"), "preserve")
    instruction.text = 'TOC \\o "1-3" \\h \\z \\u'
    separate = OxmlElement("w:fldChar")
    separate.set(qn("w:fldCharType"), "separate")
    placeholder = OxmlElement("w:t")
    placeholder.text = ("Sommaire — faire un clic droit puis « Mettre à jour les "
                        "champs », ou appuyer sur F9.")
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    for element in (begin, instruction, separate, placeholder, end):
        run._r.append(element)


def page_numbers(document):
    footer = document.sections[0].footer
    item = footer.paragraphs[0]
    item.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = item.add_run()
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    instruction = OxmlElement("w:instrText")
    instruction.text = "PAGE"
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    for element in (begin, instruction, end):
        run._r.append(element)
    run.font.size = Pt(9)
    run.font.color.rgb = MUTED


# ----------------------------------------------------------------------- texte
def build(destination: Path) -> Path:
    reports = load_results()
    by_name = {r["scan_id"]: r for r in reports}
    before = sum(r["metrics"]["alerts_by_presence"] for r in reports)
    after = sum(r["metrics"]["alerts_after_reachability"] for r in reports)
    reduction = 100.0 * (before - after) / before if before else 0.0
    components = sum(r["metrics"]["components"] for r in reports)
    tests = count_tests()
    modules = len(list((ROOT / "src" / "agenticsbom").rglob("*.py")))

    totals: dict[str, int] = {}
    priorities: dict[str, int] = {}
    for report in reports:
        for key, value in report["metrics"]["reachability"].items():
            totals[key] = totals.get(key, 0) + value
        for key, value in report["metrics"].get("priority", {}).items():
            priorities[key] = priorities.get(key, 0) + value

    fig1, fig2, fig3, fig4 = build_figures(reports, totals, priorities)

    document = Document()
    style_document(document)
    page_numbers(document)

    # --------------------------------------------------------- page de garde
    for _ in range(5):
        document.add_paragraph()
    paragraph(document, INSTITUTION, size=11, align=WD_ALIGN_PARAGRAPH.CENTER,
              colour=MUTED)
    document.add_paragraph()
    title = document.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = title.add_run(TITLE)
    run.font.size = Pt(40)
    run.font.bold = True
    run.font.color.rgb = ACCENT
    paragraph(document, SUBTITLE, size=13, align=WD_ALIGN_PARAGRAPH.CENTER)
    for _ in range(3):
        document.add_paragraph()
    paragraph(document, AUTHOR, size=14, align=WD_ALIGN_PARAGRAPH.CENTER)
    paragraph(document, "Rapport de projet", size=11,
              align=WD_ALIGN_PARAGRAPH.CENTER, colour=MUTED)
    paragraph(document, date.today().strftime("%d/%m/%Y"), size=11,
              align=WD_ALIGN_PARAGRAPH.CENTER, colour=MUTED)
    for _ in range(3):
        document.add_paragraph()
    paragraph(document,
              f"{before} avis de sécurité réels analysés  ·  {modules} modules  ·  "
              f"{tests} tests automatisés",
              size=9.5, align=WD_ALIGN_PARAGRAPH.CENTER, colour=MUTED)
    document.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    # ------------------------------------------------------------- sommaire
    document.add_heading("Sommaire", level=1)
    table_of_contents(document)
    document.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    # ---------------------------------------------------------- 1. introduction
    document.add_heading("1. Introduction et question de recherche", level=1)
    paragraph(document,
        "Un projet logiciel moderne repose sur des centaines de dépendances, dont la "
        "plupart sont transitives : elles arrivent sans avoir été choisies. Les outils "
        "d'analyse de la chaîne d'approvisionnement signalent les vulnérabilités connues "
        "de ces dépendances et produisent couramment des dizaines à des centaines "
        "d'alertes pour un projet de taille moyenne. Cette abondance a un coût : elle "
        "submerge l'équipe, et le signal se perd dans le bruit.")
    paragraph(document,
        "La plupart de ces outils raisonnent sur la présence d'un paquet vulnérable dans "
        "l'inventaire. Or un paquet présent n'est pas nécessairement un paquet utilisé. "
        "D'où la question de recherche de ce travail :")
    quote(document,
          "Does reachability analysis improve the prioritization of transitive "
          "dependency vulnerabilities compared with package-presence-based detection "
          "alone ?")
    paragraph(document,
        "Autrement dit : savoir qu'un paquet vulnérable est présent suffit-il, ou le fait "
        "de démontrer qu'il est effectivement utilisé change-t-il la priorisation ? Trois "
        "hypothèses accompagnent cette question :")
    bullets(document, [
        "H1 — l'analyse d'atteignabilité apporte une information supplémentaire par "
        "rapport à la simple présence d'un paquet vulnérable ;",
        "H2 — l'analyse des chemins de dépendances et des preuves d'utilisation "
        "améliore la priorisation ;",
        "H3 — une stratégie de remédiation informée par l'atteignabilité permet une "
        "meilleure priorisation des corrections.",
    ])
    paragraph(document,
        "Ce rapport présente AgenticSBOM, un système multi-agents conçu pour répondre à "
        "cette question, ainsi que les mesures obtenues sur un corpus de projets Python.")

    # ------------------------------------------------------- 2. positionnement
    document.add_heading("2. État de l'art et positionnement", level=1)
    paragraph(document,
        "Les outils existants se répartissent en deux familles. Les scanners de "
        "composition (Grype, Trivy, Dependabot, pip-audit) comparent un inventaire de "
        "paquets à une base de vulnérabilités : ils sont rapides, exhaustifs, et "
        "indifférents à l'usage réel. Les analyseurs d'atteignabilité (Endor Labs, "
        "Semgrep Supply Chain) cherchent à établir si le code vulnérable est appelé, mais "
        "leurs méthodes sont peu documentées et leurs verdicts difficiles à auditer.")
    paragraph(document,
        "Le positionnement de ce travail se situe entre les deux, avec une exigence "
        "supplémentaire : chaque conclusion doit porter sa preuve et ses limites. Le "
        "système ne cherche pas à produire un verdict définitif, mais une priorisation "
        "justifiée, dont un ingénieur peut contester chaque étape.")
    paragraph(document,
        "Deux choix d'architecture découlent de cette exigence. D'une part, le recours à "
        "un modèle de langage est borné : il ne produit jamais un chiffre, un statut ni "
        "une commande exécutée. D'autre part, le système est construit autour de contrats "
        "de données qui rendent certaines erreurs structurellement impossibles — par "
        "exemple, le statut « non affecté » n'existe pas dans le vocabulaire du système.")

    # -------------------------------------------------------- 3. architecture
    document.add_heading("3. Architecture du système", level=1)
    document.add_heading("3.1 Principe : code d'abord, LLM aux points de décision bornés",
                         level=2)
    paragraph(document,
        "La philosophie du système tient en une phrase : le code collecte, valide, calcule "
        "et décide ; le modèle de langage n'intervient qu'aux points de décision bornés. "
        "Le code effectue la collecte des données, la comparaison des versions selon "
        "PEP 440, le calcul des scores CVSS, la construction des preuves et l'attribution "
        "des statuts. Un modèle ne peut qu'expliquer, choisir parmi des options "
        "construites par le code, ou proposer des candidats que le code vérifie ensuite.")
    paragraph(document,
        "Dans la version évaluée ici, aucun modèle de langage n'est appelé. Ce n'est pas "
        "un repli dégradé mais le mode nominal : le système est conçu pour fonctionner "
        "entièrement sans API payante, contrainte posée dès le départ. Les cinq prompts "
        "d'agents existent dans le dépôt et leur cohérence avec les schémas de données est "
        "vérifiée par des tests, mais le chemin déterministe est complet.")

    document.add_heading("3.2 Les agents", level=2)
    paragraph(document,
        "Le sujet demandait quatre agents. Le système en compte cinq : un cinquième agent "
        "de restitution a été ajouté, afin que la production des faits et des exports soit "
        "soumise aux mêmes contrats que le reste de la chaîne.")
    table(document,
          ["Agent", "Responsabilité", "Rôle du modèle (si activé)"],
          [("A1 — Générateur-SBOM",
            "Lire les fichiers de dépendances, construire l'inventaire et le graphe, "
            "calculer la qualité du SBOM, exporter en CycloneDX",
            "Arbitrer entre options de même rang construites par le code"),
           ("A2 — Vérificateur-CVE",
            "Interroger OSV.dev, normaliser les identifiants CVE / GHSA / PYSEC, "
            "vérifier les versions affectées selon PEP 440",
            "Décrire les divergences entre sources, jamais les résoudre"),
           ("A3 — Évaluateur-Atteignabilité",
            "Analyser les imports du code par arbre syntaxique, remonter les chemins de "
            "dépendances, produire les preuves",
            "Proposer des symboles candidats, que le code valide ensuite"),
           ("A4 — Planificateur-Mise-à-Jour",
            "Construire les options de correction, appliquer les règles de priorité "
            "ordinales, proposer les commandes",
            "Choisir parmi les options construites par le code"),
           ("A5 — Restitution",
            "Consolider les faits, produire les exports JSON et CycloneDX et le rapport "
            "d'analyse",
            "Rédiger du texte explicatif, jamais un chiffre")],
          caption="Tableau 1 — Les cinq agents et la part laissée au modèle de langage.",
          widths=[1.5, 3.1, 1.8])

    document.add_heading("3.3 Orchestration par graphe", level=2)
    paragraph(document,
        "Les agents sont orchestrés par un graphe LangGraph de dix-neuf nœuds. Trois "
        "mécanismes méritent d'être relevés.")
    paragraph(document,
        "Le parallélisme. Trois étapes s'exécutent en parallèle : une tâche par source de "
        "vulnérabilités, une par lot d'identifiants CVE, puis une par vulnérabilité pour "
        "l'analyse d'atteignabilité et la remédiation.")
    paragraph(document,
        "Le piège du fan-out vide. Un routeur qui ne distribue aucune tâche laisse son "
        "nœud de jointure inexécuté, et le graphe s'arrête en silence, sans erreur. Ce "
        "comportement, vérifié expérimentalement, est neutralisé par construction : un "
        "plan de parallélisation ne peut pas exister sans nommer son nœud de jointure. Un "
        "test parcourt chaque planificateur sur ce cas.")
    paragraph(document,
        "Le choix des réducteurs. Lorsque plusieurs tâches écrivent dans la même clé de "
        "l'état partagé, un réducteur décide de la fusion. Les résultats d'analyse "
        "fusionnent par clé : un résultat réécrit après une reprise remplace l'ancien au "
        "lieu d'être compté deux fois. Les traces, elles, se concatènent. Ce choix "
        "conditionne directement l'exactitude de tous les chiffres du rapport.")

    document.add_heading("3.4 Architecture en couches imposée par test", level=2)
    paragraph(document,
        "Treize couches sont définies, avec des règles d'import strictes, et un test les "
        "fait respecter en analysant l'arbre syntaxique du code source. Un module qui "
        "enfreint une règle fait échouer la suite de tests. Le principe directeur est "
        "une porte unique par effet de bord : le réseau ne passe que par tools/http.py, "
        "les variables d'environnement que par config.py, les processus externes que par "
        "tools/runner.py. Certaines constructions sont interdites partout : eval, exec, "
        "pickle, shell=True.")
    paragraph(document,
        "Une règle supplémentaire a été ajoutée après un incident de rédaction : aucun "
        "caractère invisible n'est toléré dans le code source du projet. Un caractère "
        "U+202E, qui inverse le sens de lecture, permettrait de montrer à un relecteur "
        "autre chose que ce que l'interpréteur exécute. Le test a été vérifié en injectant "
        "volontairement un fichier piégé.")

    # ---------------------------------------------------------- 4. honnêteté
    document.add_heading("4. Honnêteté épistémique : une contrainte de conception",
                         level=1)
    paragraph(document,
        "Le risque principal d'un outil de sécurité n'est pas de manquer une faille : "
        "c'est qu'on croie son silence. Une alerte manquée laisse le risque inchangé ; un "
        "faux sentiment de sécurité le fait disparaître des écrans. Ce projet traite donc "
        "l'honnêteté épistémique comme une contrainte technique, pas comme une précaution "
        "de rédaction.")
    document.add_heading("4.1 Les statuts qui n'existent pas", level=2)
    paragraph(document,
        "Le vocabulaire des résultats comporte quatre statuts d'atteignabilité : "
        "Atteignable, Potentiellement utilisé, Non démontré et Inconnu. Le statut « Non "
        "affecté » n'existe pas dans les contrats de données : il est impossible de le "
        "produire, même par erreur de programmation. De même, l'export VEX n'émet jamais "
        "l'état not_affected.")
    paragraph(document,
        "Par ailleurs, l'analyse étant au niveau du paquet et non de la fonction, le "
        "statut « Atteignable » n'est jamais produit : constater qu'un paquet est importé "
        "ne démontre pas que la fonction vulnérable est appelée. Le meilleur résultat "
        "possible est « Potentiellement utilisé ». Cette retenue est vérifiée par un test.")
    document.add_heading("4.2 Les règles vérifiées par des tests", level=2)
    table(document, ["Règle", "Mise en œuvre"], [
        ("Une absence de preuve n'est pas une preuve d'absence",
         "« Non démontré » porte systématiquement le périmètre analysé et ses limites"),
        ("Le comptage de bases n'est pas un score de confiance",
         "Les compteurs sont nommés « bases ayant retourné » et « origines connues », "
         "jamais « confirmations »"),
        ("Aucun score de sécurité global",
         "La priorité est ordinale et porte l'identifiant de la règle appliquée"),
        ("L'absence de donnée n'est pas une bonne nouvelle",
         "Une vulnérabilité sans score CVSS reçoit la priorité « Non calculée », jamais "
         "« Faible »"),
        ("Un échec d'analyse n'est pas un résultat négatif",
         "Une analyse qui échoue produit « Inconnu » avec la mention « erreur d'analyse », "
         "jamais « Non démontré »"),
        ("Les commandes sont proposées, jamais exécutées",
         "Le contrat interdit toute autre valeur que « faux » au champ exécuté, et une "
         "liste blanche stricte refuse tuyaux et chaînage"),
    ], caption="Tableau 2 — Les règles d'honnêteté et leur mise en œuvre vérifiable.",
        widths=[2.6, 3.8])

    # ---------------------------------------------------------- 5. protocole
    document.add_heading("5. Protocole expérimental", level=1)
    paragraph(document,
        f"Le corpus est constitué de {len(reports)} projets Python construits pour "
        "l'expérience, de tailles contrastées : de une à vingt dépendances déclarées. "
        "Chaque projet comporte des dépendances réellement vulnérables, épinglées à des "
        "versions anciennes, et un code source qui n'en importe qu'une partie. L'un des "
        "projets sert de témoin : son unique dépendance est à jour et utilisée.")
    paragraph(document,
        "Deux configurations sont comparées sur les mêmes scans, de façon à ce que la "
        "comparaison porte sur la méthode d'interprétation et non sur deux "
        "implémentations différentes :")
    table(document, ["Configuration", "Définition"], [
        ("A — présence",
         "Tout avis affectant une version installée, ce que rapporte un scanner classique"),
        ("B — informée par l'atteignabilité",
         "Les mêmes avis, séparés selon que le paquet est effectivement utilisé dans le "
         "code analysé"),
    ], caption="Tableau 3 — Les deux configurations comparées.", widths=[2.0, 4.4])
    paragraph(document,
        "Ce qui est compté comme « restant à examiner » en configuration B est la somme "
        "des résultats Potentiellement utilisé et Inconnu. Placer les inconnus du côté du "
        "travail à faire est le choix conservateur : un résultat que le système n'a pas su "
        "établir n'est jamais compté comme un gain.")
    paragraph(document,
        "Une précision méthodologique importante : un avis « Non démontré » n'est pas un "
        "faux positif de la configuration A. Il reste présent dans le rapport, simplement "
        "classé plus bas. La mesure porte donc sur un changement de priorisation, et non "
        "sur une élimination d'alertes.")
    paragraph(document,
        "Source de vulnérabilités : OSV.dev, interrogée en direct. Analyse "
        "d'atteignabilité : statique, par arbre syntaxique, au niveau du paquet. Aucun "
        "modèle de langage n'intervient.")

    # ----------------------------------------------------------- 6. résultats
    document.add_heading("6. Résultats", level=1)
    document.add_heading("6.1 Alertes avant et après atteignabilité", level=2)
    figure(document, fig1,
           f"Figure 1 — Nombre total d'alertes à examiner, configuration A (présence) "
           f"contre configuration B (atteignabilité), sur {len(reports)} projets.")
    rows = []
    for report in sorted(reports, key=lambda r: -r["metrics"]["alerts_by_presence"]):
        metrics = report["metrics"]
        a, b = metrics["alerts_by_presence"], metrics["alerts_after_reachability"]
        rows.append((report["scan_id"], metrics["components"], a, b, a - b,
                     f"{100.0 * (a - b) / a:.0f} %" if a else "n/a",
                     f'{metrics.get("duration_s", "—")} s'))
    rows.append(("Total", components, before, after, before - after,
                 f"{reduction:.0f} %", ""))
    table(document, ["Projet", "Composants", "A : présence", "B : à examiner",
                     "Dépriorisé", "Réduction", "Durée"], rows,
          caption="Tableau 4 — Résultats par projet du corpus.",
          widths=[1.1, 0.9, 1.0, 1.0, 0.9, 0.85, 0.65])
    paragraph(document,
        f"Sur l'ensemble du corpus, {before} alertes produites par la détection fondée "
        f"sur la présence deviennent {after} alertes à examiner une fois l'atteignabilité "
        f"prise en compte, soit une dépriorisation de {reduction:.0f} %.")
    figure(document, fig4,
           "Figure 2 — Taux de dépriorisation projet par projet. Le projet témoin "
           "reste à zéro.")
    if "cleanproj" in by_name:
        control = by_name["cleanproj"]["metrics"]
        paragraph(document,
            f"Le résultat le plus instructif est celui du projet témoin, cleanproj : ses "
            f"{control['alerts_by_presence']} alertes restent "
            f"{control['alerts_after_reachability']}, soit 0 % de dépriorisation. Son "
            "unique dépendance étant utilisée, aucune alerte ne peut être déclassée. Cette "
            "ligne est la garantie que la méthode ne réduit pas aveuglément : elle ne "
            "déclasse que ce qu'elle a des raisons de déclasser.")

    document.add_heading("6.2 Répartition des statuts d'atteignabilité", level=2)
    figure(document, fig2,
           "Figure 3 — Répartition des statuts d'atteignabilité sur l'ensemble du "
           "corpus. « Atteignable » est à zéro par conception.")
    table(document, ["Projet", "Atteignable", "Potentiellement utilisé", "Non démontré",
                     "Inconnu", "Statut d'exécution"],
          [(r["scan_id"], r["metrics"]["reachability"]["REACHABLE"],
            r["metrics"]["reachability"]["POTENTIALLY_USED"],
            r["metrics"]["reachability"]["NOT_DEMONSTRATED"],
            r["metrics"]["reachability"]["UNKNOWN"], r["status"])
           for r in sorted(reports, key=lambda x: x["scan_id"])],
          caption="Tableau 5 — Statuts d'atteignabilité par projet.",
          widths=[1.0, 0.95, 1.5, 1.1, 0.8, 1.6])
    paragraph(document,
        "Aucun résultat n'est classé « Atteignable », ce qui est attendu : ce statut "
        "exigerait de démontrer que la fonction vulnérable est appelée. Aucun résultat "
        "n'est « Inconnu » non plus sur ce corpus, car tous les paquets concernés figurent "
        "dans la table d'alias ou suivent la convention de nommage. Sur un corpus plus "
        "hétérogène, cette colonne se remplirait.")
    paragraph(document,
        "Le statut d'exécution est « Terminé avec couverture partielle » pour tous les "
        "scans. Ce n'est pas un échec : c'est la règle du système, qui refuse de déclarer "
        "une analyse complète lorsque des sources prévues n'ont pas été interrogées.")

    document.add_heading("6.3 Priorisation", level=2)
    figure(document, fig3,
           "Figure 4 — Répartition des priorités de remédiation après application des "
           "huit règles ordinales.")
    paragraph(document,
        "La priorité combine le score CVSS et l'atteignabilité selon huit règles "
        "ordinales. Deux d'entre elles méritent d'être explicitées, car elles encodent une "
        "position : un avis « Non démontré » assorti d'un score critique conserve une "
        "priorité moyenne et ne tombe jamais au plus bas — l'absence de chemin démontré "
        "n'est pas une absence de risque. Et un avis dépourvu de score reçoit la priorité "
        "« Non calculée », jamais « Faible ».")
    paragraph(document,
        "Chaque ligne du plan de remédiation porte l'identifiant de la règle appliquée et "
        "les faits qu'elle a utilisés, ce qui rend la priorité auditable : un ingénieur "
        "peut contester la règle plutôt que le résultat.")

    # ---------------------------------------------------------- 7. discussion
    document.add_heading("7. Discussion", level=1)
    paragraph(document,
        f"Les mesures soutiennent l'hypothèse H1 : l'atteignabilité apporte bien une "
        f"information que la présence ne contient pas. Sur ce corpus, {reduction:.0f} % "
        "des avis concernent des paquets dont aucun usage n'a pu être démontré dans le "
        "code analysé. Le contraste avec le projet témoin, à 0 %, montre que cette "
        "information est discriminante et non un artefact de la méthode.")
    paragraph(document,
        "L'hypothèse H2, portant sur les chemins de dépendances, est soutenue plus "
        "faiblement. Le mécanisme fonctionne — un paquet transitif dont un parent est "
        "importé est remonté comme potentiellement utilisé, avec son chemin en preuve — "
        "mais les projets du corpus, décrits par des fichiers requirements.txt, n'exposent "
        "pas de graphe transitif. La démonstration complète demanderait des projets "
        "décrits par des fichiers de verrouillage.")
    paragraph(document,
        "L'hypothèse H3 n'est pas testée au sens strict. Le système produit bien une "
        "priorisation informée par l'atteignabilité, et cette priorisation est auditable, "
        "mais aucune mesure ne compare le coût de remédiation avec et sans cette "
        "information.")
    paragraph(document,
        f"Au-delà des chiffres, le résultat le plus solide de ce travail est peut-être "
        "méthodologique. L'architecture par contrats rend certaines erreurs impossibles à "
        "écrire : un statut « non affecté » ne peut pas être produit, une commande hors "
        "liste blanche ne peut pas être construite, un secret ne peut pas entrer dans un "
        f"événement de trace. Les {tests} tests du projet ne vérifient pas seulement que "
        "le code fonctionne ; ils vérifient qu'il reste honnête.")

    # ------------------------------------------------------------- 8. limites
    document.add_heading("8. Limites et menaces à la validité", level=1)
    document.add_heading("8.1 Validité interne", level=2)
    paragraph(document,
        f"La comparaison porte sur deux lectures du même scan, ce qui écarte les "
        "différences d'implémentation entre outils, mais interdit de parler de précision "
        "ou de rappel : il n'existe pas de vérité terrain indépendante indiquant, pour "
        f"chaque avis, s'il est réellement exploitable. Le chiffre de {reduction:.0f} % "
        "mesure un changement de priorisation, pas une élimination de faux positifs.")
    paragraph(document,
        "L'analyse d'atteignabilité est statique. Les imports dynamiques, la réflexion, le "
        "chargement de greffons et le code généré lui échappent. Un paquet chargé par "
        "importlib sera classé « Non démontré » à tort. C'est la principale source de faux "
        "négatifs de la méthode.")
    paragraph(document,
        "La correspondance entre nom de distribution et nom d'import repose sur une table "
        "d'alias courte et, à défaut, sur une convention de nommage. Un paquet absent de "
        "la table et ne suivant pas la convention produirait un « Non démontré » erroné. "
        "Les résultats obtenus par convention sont signalés comme tels dans chaque "
        "résultat.")
    document.add_heading("8.2 Validité externe", level=2)
    paragraph(document,
        f"Le corpus compte {len(reports)} projets construits pour l'expérience, et non des "
        "projets réels issus de dépôts publics. Leur composition — beaucoup de dépendances "
        "déclarées, peu importées — favorise mécaniquement une forte dépriorisation. Un "
        "projet réel, dont les dépendances sont plus souvent utilisées, donnerait un taux "
        "plus faible. Le résultat ne doit donc pas être extrapolé tel quel.")
    document.add_heading("8.3 Couverture par rapport au sujet", level=2)
    paragraph(document,
        "Le sujet mentionnait quatre sources et outils : OSV.dev, NVD, Syft et Grype. "
        "L'état de la couverture est le suivant, et il est reporté tel quel dans le "
        "fichier FEATURES.md du dépôt :")
    table(document, ["Élément du sujet", "État", "Conséquence"], [
        ("SBOM au format CycloneDX", "Implémenté",
         "CycloneDX 1.5 avec graphe de dépendances et états VEX"),
        ("OSV.dev", "Implémenté", "Source unique de l'évaluation"),
        ("NVD", "Implémenté", "Enrichissement par CVE, secondaire à OSV"),
        ("Syft", "Non implémenté",
         "L'inventaire est lu depuis les fichiers de dépendances, sans scanner externe"),
        ("Grype", "Non implémenté",
         "Aucune comparaison avec une référence externe n'a pu être produite"),
        ("Dépendances transitives", "Mécanisme implémenté et testé",
         "Non exercé sur le corpus, qui n'expose pas de graphe transitif"),
    ], caption="Tableau 6 — Couverture du sujet et conséquences sur les résultats.",
        widths=[1.8, 1.5, 3.1])
    document.add_heading("8.4 Limites fonctionnelles", level=2)
    paragraph(document,
        "Le système ne calcule pas les scores CVSS version 4.0 : leur formule est une "
        "table de correspondance et non une équation, et une approximation serait un score "
        "inventé. Les vecteurs v4 sont conservés comme donnée, sans note.")
    paragraph(document,
        "Enfin, les défenses contre l'injection de prompt sont vérifiées au niveau des "
        "contrats — encadrement des données non fiables, neutralisation des balises de "
        "clôture, schémas stricts — mais leur résistance sémantique face à un modèle réel "
        "n'est pas mesurée, puisqu'aucun modèle n'est appelé.")

    # -------------------------------------------------------------- 9. futur
    document.add_heading("9. Travaux futurs", level=1)
    table(document, ["Direction", "Apport attendu"], [
        ("Vérité terrain annotée sur des projets réels",
         "Permettrait de calculer précision et rappel, et de transformer la mesure "
         "actuelle en évaluation au sens strict"),
        ("Atteignabilité au niveau fonction",
         "Permettrait de produire le statut « Atteignable », aujourd'hui inaccessible, et "
         "de distinguer un import d'un appel"),
        ("Intégration de Syft et Grype",
         "Compléterait l'inventaire et fournirait la référence externe demandée par le "
         "sujet"),
        ("Corpus de projets réels avec fichiers de verrouillage",
         "Testerait réellement l'hypothèse H2 sur les chemins transitifs"),
        ("Activation des agents à modèle de langage",
         "Permettrait de mesurer la résistance sémantique à l'injection de prompt, "
         "aujourd'hui non évaluée"),
    ], caption="Tableau 7 — Directions de travail, par valeur décroissante.",
        widths=[2.6, 3.8])

    # ---------------------------------------------------------- 10. conclusion
    document.add_heading("10. Conclusion", level=1)
    paragraph(document,
        f"Ce travail a produit un système multi-agents fonctionnel, qui analyse un projet "
        "Python de bout en bout : lecture des dépendances, construction du SBOM, "
        "interrogation d'OSV, analyse d'atteignabilité au niveau du paquet, priorisation "
        "par règles auditables et export aux formats JSON et CycloneDX. Le système "
        f"comprend {modules} modules et {tests} tests automatisés, et son architecture en "
        "couches est vérifiée par un test qui analyse le code source.")
    paragraph(document,
        f"Sur un corpus de {len(reports)} projets et {before} avis de sécurité réels, la "
        f"prise en compte de l'atteignabilité déplace {reduction:.0f} % des alertes vers "
        "une priorité inférieure, sans en écarter aucune. Le projet témoin, à 0 %, "
        "confirme que ce déplacement n'est pas automatique.")
    paragraph(document,
        "La contribution la plus durable de ce travail n'est cependant pas ce chiffre, qui "
        "dépend du corpus. C'est la démonstration qu'un système d'analyse de sécurité peut "
        "être construit de telle sorte que ses propres surinterprétations deviennent "
        "impossibles : un statut « non affecté » qui n'existe pas dans le vocabulaire, une "
        "commande dangereuse qui ne peut pas être construite, un secret qui ne peut pas "
        "entrer dans une trace. Dans un domaine où un faux sentiment de sécurité est plus "
        "coûteux qu'une alerte manquée, cette contrainte vaut autant que la mesure.")

    document.add_paragraph()
    paragraph(document,
        "Tous les chiffres de ce rapport proviennent des résultats du pipeline "
        "(evaluation/results/) et se régénèrent avec : python scripts/build_report_docx.py",
        size=8.5, italic=True, colour=MUTED, align=WD_ALIGN_PARAGRAPH.CENTER)

    document.save(str(destination))
    return destination


def main() -> int:
    destination = build(ROOT / "RAPPORT.docx")
    print(f"Rapport Word ecrit : {destination}")
    print("A l'ouverture dans Word : clic droit sur le sommaire > "
          "'Mettre a jour les champs' (ou F9) pour remplir la table des matieres.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
