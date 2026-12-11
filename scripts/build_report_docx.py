"""Construit le rapport de projet au format Word, en structure de rapport de fin d'études.

Séparation voulue : le texte vit dans `report_content.py`, les schémas dans
`report_figures.py`, la mise en page ici. Modifier une phrase ne demande donc pas de
toucher au code de mise en forme.

Règle qui tient tout le document : **aucun chiffre n'est écrit à la main**. Tous sont
lus dans `evaluation/results/*.json`, produits par le pipeline. Un chiffre faux ne peut
venir que d'une analyse fausse, jamais d'une faute de frappe.

Les captures d'écran sont remplacées par des encadrés dessinés, qui indiquent quoi
capturer et comment les remplacer dans Word. La mise en page est ainsi définitive.

Usage :  python scripts/build_report_docx.py
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIGURES = ROOT / "evaluation" / "results" / "figures"
CAPTURES = ROOT / "docs" / "captures"
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
from docx import Document  # noqa: E402
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK  # noqa: E402
from docx.oxml import OxmlElement  # noqa: E402
from docx.oxml.ns import qn  # noqa: E402
from docx.shared import Inches, Pt, RGBColor  # noqa: E402

import report_figures  # noqa: E402
from report_figures import bar_figure  # noqa: E402
from report_content import content  # noqa: E402

AUTHOR = "Yassine Salhi"
INSTITUTION = "Projet de fin d'année"
MODULE = "Module Intelligence Artificielle Agentique"
TITLE = "AgenticSBOM"
SUBTITLE = ("Plateforme multi-agents d'analyse de la chaîne d'approvisionnement "
            "logicielle et de priorisation du risque par atteignabilité")

ACCENT = RGBColor(0x7F, 0x1D, 0x1D)
MUTED = RGBColor(0x6B, 0x72, 0x80)


# ------------------------------------------------------------------- données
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


#: Regroupement des dossiers de tests en domaines nommes pour le rapport.
#: L'ordre est celui du tableau ; le libelle dit ce que le domaine verifie.
TEST_DOMAINS = [
    ("tests/test_schemas.py", "Contrats métier",
     "Les règles de validation : preuves exigées, cohérences, interdits"),
    ("tests/orchestration", "Orchestration",
     "Réducteurs, routeurs, parallélisme vide, sérialisation, états du scan"),
    ("tests/security", "Sécurité",
     "Texte non fiable, masquage des secrets, chemins Windows, fichiers reçus"),
    ("tests/runtime", "Contrats d'exécution",
     "Configuration du scan, ports injectés, décisions humaines"),
    ("tests/tools", "Outils réseau",
     "Client HTTP, connecteurs OSV et NVD, calcul CVSS"),
    ("tests/services", "Services d'analyse",
     "Lecture des dépendances, SBOM, atteignabilité, remédiation"),
    ("tests/config", "Configuration",
     "Réglages, secrets, limites, lecture du fichier .env"),
    ("tests/dashboard", "Tableau de bord",
     "Graphiques, thème, et l'application réellement exécutée page par page"),
    ("tests/reporting", "Restitution",
     "CycloneDX, PDF relu page par page, constructeur de paragraphes"),
    ("tests/architecture", "Architecture",
     "Règles d'import, portes d'effets de bord, interdits, caractères invisibles"),
    ("tests/worker", "Lancement d'analyse",
     "Sous-processus, refus des identifiants dangereux, échecs rendus en valeur"),
    ("tests/test_version_matcher.py", "Comparaison de versions",
     "PEP 440, plages d'événements OSV, refus de conclure hors PyPI"),
    ("tests/test_packaging.py", "Paquet et installation",
     "Épingles de versions, marqueurs, fichiers cités par la documentation"),
    ("tests/test_report_validator.py", "Validation des textes",
     "Tout chiffre d'un texte rédigé doit exister dans la fiche de faits"),
    ("tests/test_prompts.py", "Prompts des agents",
     "Cohérence entre les invites et les contrats qu'elles doivent produire"),
]


def collect_tests() -> tuple[int, list[tuple[str, str, str]]]:
    """Le nombre de tests, et leur repartition par domaine.

    Compte depuis pytest plutot que de recopier des nombres : un tableau de
    repartition ecrit a la main vieillit des le test suivant.
    """
    try:
        out = subprocess.run([str(ROOT / ".venv/Scripts/python.exe"), "-m", "pytest",
                              "--collect-only", "-q"], capture_output=True, text=True,
                             cwd=str(ROOT), timeout=300).stdout
    except Exception:
        return 0, []
    noeuds = [l.split("::")[0].replace("\\", "/") for l in out.splitlines() if "::" in l]
    lignes, restants = [], list(noeuds)
    for prefixe, nom, quoi in TEST_DOMAINS:
        pris = [n for n in restants if n == prefixe or n.startswith(prefixe + "/")]
        restants = [n for n in restants if n not in pris]
        if pris:
            lignes.append((nom, str(len(pris)), quoi))
    if restants:
        lignes.append(("Autres", str(len(restants)),
                       "Cohérence du paquet, prompts, validateur de rapport, versions"))
    lignes.sort(key=lambda r: -int(r[1]))
    return len(noeuds), lignes


def load_locked() -> list[dict]:
    """Les resultats du corpus verrouille, s'ils existent.

    Ce corpus est le seul a porter un graphe transitif : sans lui, le rapport ne peut
    rien dire du risque transitif, qui est pourtant sa question.
    """
    dossier = ROOT / "evaluation" / "results_locked"
    if not dossier.is_dir():
        return []
    return [json.loads(f.read_text(encoding="utf-8"))
            for f in sorted(dossier.glob("*.json"))]


def families(reports: list[dict]) -> dict:
    """Avis et travail restant, par famille de dependance."""
    totals = {"DIRECT": [0, 0], "TRANSITIVE": [0, 0]}
    for report in reports:
        split = report["metrics"].get("by_dependency_type") or {}
        for family in totals:
            entry = split.get(family) or {}
            totals[family][0] += entry.get("alerts", 0)
            totals[family][1] += entry.get("still_to_examine", 0)
    return {family: {"alerts": a, "remaining": r,
                     "reduction": 100.0 * (a - r) / a if a else 0.0}
            for family, (a, r) in totals.items()}


def distinct_totals(reports: list[dict]) -> dict:
    reported = sum((r["metrics"].get("distinct_vulnerabilities") or {}).get("reported", 0)
                   for r in reports)
    distinct = sum((r["metrics"].get("distinct_vulnerabilities") or {}).get("distinct", 0)
                   for r in reports)
    return {"reported": reported, "distinct": distinct,
            "duplicates": reported - distinct,
            "share": 100.0 * (reported - distinct) / reported if reported else 0.0}


def gather() -> tuple[dict, list[dict]]:
    reports = load_results()
    locked = load_locked()
    nombre_tests, repartition = collect_tests()
    before = sum(r["metrics"]["alerts_by_presence"] for r in reports)
    after = sum(r["metrics"]["alerts_after_reachability"] for r in reports)
    totals: dict[str, int] = {}
    priorities: dict[str, int] = {}
    for report in reports:
        for key, value in report["metrics"]["reachability"].items():
            totals[key] = totals.get(key, 0) + value
        for key, value in report["metrics"].get("priority", {}).items():
            priorities[key] = priorities.get(key, 0) + value
    data = {
        "before": before, "after": after,
        "reduction": 100.0 * (before - after) / before if before else 0.0,
        "projects": len(reports),
        "components": sum(r["metrics"]["components"] for r in reports),
        "tests": nombre_tests, "test_rows": repartition,
        # Les __init__.py ne sont pas des modules : les compter gonflerait
        # le chiffre affiche en couverture de 9 unites.
        "modules": len([p for p in (ROOT / "src" / "agenticsbom").rglob("*.py")
                        if p.name != "__init__.py"]),
        "totals": totals, "priorities": priorities,
        # Le corpus verrouille : le seul qui porte un graphe transitif.
        "locked": {
            "projects": len(locked),
            "before": sum(r["metrics"]["alerts_by_presence"] for r in locked),
            "after": sum(r["metrics"]["alerts_after_reachability"] for r in locked),
            "families": families(locked),
            "distinct": distinct_totals(locked),
        } if locked else None,
        "distinct": distinct_totals(reports),
    }
    return data, reports


# ------------------------------------------------------------------- figures
def build_figures(data: dict, reports: list[dict]) -> tuple[dict[str, Path], list[str]]:
    figures, generated = report_figures.build_all(FIGURES)
    figures["fig1"] = bar_figure(
        ["A — par présence du paquet", "B — après atteignabilité"],
        [data["before"], data["after"]], "fig1_comparaison.png",
        "Alertes à examiner, configurations A et B",
        directory=FIGURES, colours=["#7f1d1d", "#b45309"])
    labels = ["Atteignable", "Potentiellement utilisé", "Inconnu", "Non démontré"]
    keys = ["REACHABLE", "POTENTIALLY_USED", "UNKNOWN", "NOT_DEMONSTRATED"]
    figures["fig2"] = bar_figure(
        labels, [data["totals"].get(k, 0) for k in keys], "fig2_atteignabilite.png",
        "Répartition des statuts d'atteignabilité", directory=FIGURES,
        colours=["#7f1d1d", "#b45309", "#475569", "#94a3b8"])
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
    names = ["Critique", "Élevée", "Moyenne", "Faible", "Non calculée"]
    figures["fig3"] = bar_figure(
        names, [data["priorities"].get(k, 0) for k in order], "fig3_priorite.png",
        "Répartition des priorités de remédiation", directory=FIGURES,
        colours=["#7f1d1d", "#b45309", "#92400e", "#94a3b8", "#475569"])
    figures["fig4"] = bar_figure(
        [r["scan_id"] for r in reports],
        [100.0 * (r["metrics"]["alerts_by_presence"]
                  - r["metrics"]["alerts_after_reachability"])
         / r["metrics"]["alerts_by_presence"] if r["metrics"]["alerts_by_presence"] else 0
         for r in reports],
        "fig4_par_projet.png", "Taux de dépriorisation par projet (%)",
        directory=FIGURES, horizontal=False)
    return report_figures.resolve(figures, CAPTURES, generated)


# ------------------------------------------------------------- mise en forme
def style_document(document: Document) -> None:
    normal = document.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(11)
    normal.paragraph_format.space_after = Pt(8)
    normal.paragraph_format.line_spacing = 1.15
    for name, size, colour in (("Heading 1", 17, ACCENT), ("Heading 2", 13, None),
                               ("Heading 3", 11.5, None)):
        style = document.styles[name]
        style.font.name = "Calibri"
        style.font.size = Pt(size)
        style.font.bold = True
        if colour is not None:
            style.font.color.rgb = colour


def paragraph(document, text, *, italic=False, size=None, align=None, colour=None,
              bold=False):
    """Un paragraphe, en interpretant `**gras**`.

    Le gras est ecrit dans le texte plutot que passe en parametre : une phrase dont
    seuls quelques mots portent la charge doit pouvoir les signaler sans couper la
    phrase en trois appels.
    """
    item = document.add_paragraph()
    for morceau, fort in decoupe_gras(text):
        run = item.add_run(morceau)
        run.italic = italic
        run.bold = bold or fort
        if size:
            run.font.size = Pt(size)
        if colour:
            run.font.color.rgb = colour
    item.alignment = align if align else WD_ALIGN_PARAGRAPH.JUSTIFY
    return item


def decoupe_gras(text: str) -> list[tuple[str, bool]]:
    morceaux = []
    for part in re.split(r"(\*\*[^*]+\*\*)", text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            morceaux.append((part[2:-2], True))
        else:
            morceaux.append((part, False))
    return morceaux or [(text, False)]


def caption(document, text):
    item = document.add_paragraph()
    item.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = item.add_run(text)
    run.font.size = Pt(8.5)
    run.font.color.rgb = MUTED
    run.italic = True


def table(document, headers, rows, legend=None, widths=None):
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
                run.font.size = Pt(8.5)
    if widths:
        for row in item.rows:
            for index, width in enumerate(widths[:len(headers)]):
                row.cells[index].width = Inches(width)
    if legend:
        caption(document, legend)


def figure(document, path: Path, legend: str, width: float = 6.1):
    document.add_picture(str(path), width=Inches(width))
    document.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    caption(document, legend)


def field(document, instruction: str, placeholder: str):
    item = document.add_paragraph()
    run = item.add_run()
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    text = OxmlElement("w:instrText")
    text.set(qn("xml:space"), "preserve")
    text.text = instruction
    separate = OxmlElement("w:fldChar")
    separate.set(qn("w:fldCharType"), "separate")
    holder = OxmlElement("w:t")
    holder.text = placeholder
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    for element in (begin, text, separate, holder, end):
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


# ------------------------------------------------------------------ document
def build(destination: Path) -> Path:
    data, reports = gather()
    figures, missing = build_figures(data, reports)
    document = Document()
    style_document(document)
    page_numbers(document)

    # ------------------------------------------------------- page de garde
    for _ in range(4):
        document.add_paragraph()
    paragraph(document, INSTITUTION, size=11.5, align=WD_ALIGN_PARAGRAPH.CENTER,
              colour=MUTED)
    paragraph(document, MODULE, size=11.5, align=WD_ALIGN_PARAGRAPH.CENTER,
              colour=MUTED)
    document.add_paragraph()
    title = document.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = title.add_run(TITLE)
    run.font.size = Pt(42)
    run.font.bold = True
    run.font.color.rgb = ACCENT
    paragraph(document, SUBTITLE, size=13, align=WD_ALIGN_PARAGRAPH.CENTER)
    for _ in range(4):
        document.add_paragraph()
    paragraph(document, AUTHOR, size=14, align=WD_ALIGN_PARAGRAPH.CENTER, bold=True)
    paragraph(document, "Rapport de projet", size=11,
              align=WD_ALIGN_PARAGRAPH.CENTER, colour=MUTED)
    paragraph(document, date.today().strftime("%d/%m/%Y"), size=11,
              align=WD_ALIGN_PARAGRAPH.CENTER, colour=MUTED)
    for _ in range(3):
        document.add_paragraph()
    paragraph(document,
              f"{data['before']} avis de sécurité réels analysés  ·  "
              f"{data['modules']} modules  ·  {data['tests']} tests automatisés",
              size=9.5, align=WD_ALIGN_PARAGRAPH.CENTER, colour=MUTED)
    document.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    # ------------------------------------------------------------- résumé
    document.add_heading("Résumé", level=1)
    paragraph(document,
        "Les outils d'analyse de la chaîne d'approvisionnement logicielle signalent les "
        "vulnérabilités connues des dépendances d'un projet, mais raisonnent sur leur "
        "simple présence dans l'inventaire. Ils produisent ainsi des dizaines à des "
        "centaines d'alertes, dont beaucoup concernent du code jamais utilisé. Ce travail "
        "construit et évalue AgenticSBOM, un système multi-agents qui distingue les "
        "paquets vulnérables présents de ceux effectivement utilisés par le code analysé.")
    paragraph(document,
        f"Le système comprend cinq agents orchestrés par un graphe : construction du "
        "SBOM au format CycloneDX, vérification des vulnérabilités auprès d'OSV et de "
        "NVD, analyse d'atteignabilité par arbre syntaxique, planification des mises à "
        f"jour selon des règles auditables, et restitution. Sur un corpus de "
        f"{data['projects']} projets et {data['before']} avis réels, la prise en compte "
        f"de l'atteignabilité déplace {data['reduction']:.0f} pour cent des alertes vers "
        "une priorité inférieure, sans en écarter aucune ; un projet témoin, dont la "
        "seule dépendance est utilisée, reste à zéro pour cent.")
    paragraph(document,
        "Au-delà de la mesure, le travail défend une position de conception : les "
        "surinterprétations d'un outil de sécurité doivent être rendues impossibles par "
        "ses contrats de données plutôt qu'évitées par convention. Le statut « non "
        "affecté » n'existe pas dans le vocabulaire du système, et le statut "
        "« atteignable » n'est jamais produit faute de pouvoir être démontré au niveau "
        "d'analyse retenu.")
    paragraph(document,
        "Mots-clés : chaîne d'approvisionnement logicielle, SBOM, CycloneDX, "
        "atteignabilité, dépendances transitives, systèmes multi-agents, priorisation du "
        "risque, OSV, NVD.", italic=True, size=10)

    document.add_heading("Abstract", level=1)
    paragraph(document,
        "Software supply chain scanners report known vulnerabilities in a project's "
        "dependencies, but reason about their mere presence in the inventory. They "
        "therefore produce tens to hundreds of alerts, many of which concern code that is "
        "never used. This work builds and evaluates AgenticSBOM, a multi-agent system "
        "that distinguishes vulnerable packages that are present from those actually used "
        "by the analysed code.")
    paragraph(document,
        f"The system comprises five agents orchestrated by a graph: CycloneDX SBOM "
        "generation, vulnerability verification against OSV and NVD, reachability "
        "analysis through abstract syntax trees, update planning driven by auditable "
        f"rules, and reporting. Across {data['projects']} projects and "
        f"{data['before']} real advisories, accounting for reachability moves "
        f"{data['reduction']:.0f} per cent of alerts to a lower priority without "
        "discarding any; a control project whose single dependency is used stays at zero "
        "per cent.")
    paragraph(document,
        "Keywords: software supply chain, SBOM, CycloneDX, reachability, transitive "
        "dependencies, multi-agent systems, risk prioritisation, OSV, NVD.",
        italic=True, size=10)
    document.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    # ----------------------------------------------------------- sommaires
    document.add_heading("Table des matières", level=1)
    field(document, 'TOC \\o "1-3" \\h \\z \\u',
          "Clic droit ici puis « Mettre à jour les champs » (ou F9) pour remplir le "
          "sommaire.")
    document.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    document.add_heading("Liste des figures", level=1)
    field(document, 'TOC \\h \\z \\c "Figure"',
          "F9 pour remplir la liste des figures.")
    document.add_heading("Liste des tableaux", level=1)
    field(document, 'TOC \\h \\z \\c "Tableau"',
          "F9 pour remplir la liste des tableaux.")
    document.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    # --------------------------------------------------------- abréviations
    document.add_heading("Abréviations et définitions", level=1)
    table(document, ["Terme", "Signification"], [
        ("SBOM", "Software Bill of Materials : inventaire des composants d'un logiciel"),
        ("CycloneDX", "Format standard de SBOM, publié par l'OWASP"),
        ("VEX", "Vulnerability Exploitability eXchange : déclaration de l'exploitabilité "
                "d'une vulnérabilité dans un produit donné"),
        ("CVE", "Common Vulnerabilities and Exposures : identifiant public d'une "
                "vulnérabilité"),
        ("GHSA", "GitHub Security Advisory : identifiant d'avis publié par GitHub"),
        ("CVSS", "Common Vulnerability Scoring System : notation de gravité d'une "
                 "vulnérabilité"),
        ("OSV", "Open Source Vulnerabilities : base ouverte interrogeable par paquet"),
        ("NVD", "National Vulnerability Database : base de référence du NIST"),
        ("PURL", "Package URL : identifiant normalisé d'un paquet et de sa version"),
        ("PEP 440", "Norme de numérotation et de comparaison des versions Python"),
        ("AST", "Abstract Syntax Tree : représentation syntaxique d'un code source"),
        ("Dépendance directe", "Déclarée explicitement par le projet"),
        ("Dépendance transitive", "Installée parce qu'une autre dépendance l'exige"),
        ("Atteignabilité", "Caractère effectivement utilisé, par le code analysé, d'un "
                           "composant vulnérable"),
    ], widths=[1.5, 4.9])
    document.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    # ------------------------------------------------------------- contenu
    corpus_rows = []
    for report in sorted(reports, key=lambda r: -r["metrics"]["alerts_by_presence"]):
        metrics = report["metrics"]
        a, b = metrics["alerts_by_presence"], metrics["alerts_after_reachability"]
        corpus_rows.append((report["scan_id"], metrics["components"], a, b, a - b,
                            f"{100.0 * (a - b) / a:.0f} %" if a else "n/a",
                            f'{metrics.get("duration_s", "—")} s'))
    corpus_rows.append(("Total", data["components"], data["before"], data["after"],
                        data["before"] - data["after"],
                        f"{data['reduction']:.0f} %", ""))

    reach_rows = [(r["scan_id"], r["metrics"]["reachability"]["REACHABLE"],
                   r["metrics"]["reachability"]["POTENTIALLY_USED"],
                   r["metrics"]["reachability"]["NOT_DEMONSTRATED"],
                   r["metrics"]["reachability"]["UNKNOWN"], r["status"])
                  for r in sorted(reports, key=lambda x: x["scan_id"])]

    by_name = {r["scan_id"]: r for r in reports}
    control_text = ""
    if "cleanproj" in by_name:
        metrics = by_name["cleanproj"]["metrics"]
        control_text = (
            f"Le résultat le plus instructif du corpus est celui du projet témoin : ses "
            f"{metrics['alerts_by_presence']} alertes restent "
            f"{metrics['alerts_after_reachability']}, soit zéro pour cent de "
            "dépriorisation. Son unique dépendance étant utilisée, aucune alerte ne peut "
            "être déclassée. Cette ligne est la garantie que la méthode ne réduit pas "
            "aveuglément : elle ne déclasse que ce qu'elle a des raisons de déclasser.")

    for kind, payload in content(data):
        if kind == "h1":
            document.add_heading(payload, level=1)
        elif kind == "h2":
            document.add_heading(payload, level=2)
        elif kind == "h3":
            document.add_heading(payload, level=3)
        elif kind == "p":
            paragraph(document, control_text if payload == "__control__" else payload)
        elif kind == "quote":
            item = paragraph(document, payload, italic=True,
                             align=WD_ALIGN_PARAGRAPH.CENTER)
            item.paragraph_format.left_indent = Inches(0.5)
            item.paragraph_format.right_indent = Inches(0.5)
        elif kind == "bullets":
            for line in payload:
                document.add_paragraph(line, style="List Bullet")
        elif kind == "table":
            headers, rows, legend, widths = payload
            if headers == "__corpus__":
                table(document, ["Projet", "Composants", "A : présence",
                                 "B : à examiner", "Dépriorisé", "Réduction", "Durée"],
                      corpus_rows, legend, [1.0, 0.9, 1.0, 1.05, 0.9, 0.85, 0.7])
            elif headers == "__reach__":
                table(document, ["Projet", "Atteignable", "Potentiellement utilisé",
                                 "Non démontré", "Inconnu", "Statut d'exécution"],
                      reach_rows, legend, [1.0, 0.9, 1.45, 1.0, 0.75, 1.6])
            else:
                table(document, headers, rows, legend, widths)
        elif kind == "figure":
            key, legend = payload
            figure(document, figures[key], legend)
        elif kind == "pagebreak":
            document.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    # ------------------------------------------------------------- annexes
    document.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
    document.add_heading("Annexe A — Commandes du projet", level=1)
    table(document, ["Commande", "Effet"], [
        (".\\scripts\\setup.ps1",
         "Installe tout depuis zéro : environnement, dépendances, tests"),
        (".\\scripts\\run_tests.ps1", "Exécute la suite de tests complète"),
        ("agenticsbom scan --path <dossier> --allow-any-path",
         "Analyse un projet et produit JSON, CycloneDX et rapport HTML"),
        ("agenticsbom scan ... --nvd --nvd-max 10",
         "Ajoute l'enrichissement NVD, plafonné"),
        (".\\scripts\\run_dashboard.ps1", "Démarre le tableau de bord"),
        ("python evaluation\\run_evaluation.py",
         "Analyse le corpus et produit les tableaux de comparaison"),
        ("python scripts\\build_report_docx.py", "Régénère ce rapport"),
    ], "Tableau A.1 — Commandes principales.", [3.0, 3.4])

    document.add_heading("Annexe B — Structure d'un résultat d'analyse", level=1)
    paragraph(document,
        "Chaque analyse produit un fichier JSON revalidable par les contrats, dont les "
        "sections principales sont les suivantes :")
    table(document, ["Section", "Contenu"], [
        ("coverage", "Sources interrogées, sources non interrogées, niveau d'analyse, "
                     "usage ou non d'un modèle de langage, notes de couverture"),
        ("sbom", "Qualité de l'inventaire avec sa justification, composants, arêtes du "
                 "graphe"),
        ("vulnerabilities", "Avis retenus, avec identifiants, intervalles affectés, "
                            "versions corrigées, notations et provenance"),
        ("findings", "Résultat d'atteignabilité par vulnérabilité, avec preuves, "
                     "périmètre analysé et limites"),
        ("remediation", "Plan par vulnérabilité, avec règle de priorité, faits utilisés "
                        "et commande proposée"),
        ("metrics", "Les chiffres de comparaison repris dans ce rapport"),
        ("errors", "Erreurs de nœud, nettoyées de tout secret"),
    ], "Tableau B.1 — Sections du résultat d'analyse.", [1.5, 4.9])

    document.add_heading("Annexe C — Reproductibilité", level=1)
    paragraph(document,
        "Tous les chiffres de ce rapport proviennent des fichiers de résultats produits "
        "par le pipeline, dans evaluation/results/. Le document se régénère intégralement "
        "avec la commande python scripts/build_report_docx.py. Aucune valeur n'est saisie "
        "manuellement dans le texte.")
    paragraph(document,
        "L'état de maturité de chaque fonctionnalité, avec sa preuve et ses limites, est "
        "tenu à jour dans le fichier FEATURES.md du dépôt. La conception détaillée, "
        "l'architecture, le modèle de menace et les limites figurent dans le dossier "
        "docs/.")

    document.save(str(destination))
    return destination, missing


def main() -> int:
    destination, missing = build(ROOT / "RAPPORT.docx")
    print(f"Rapport Word ecrit : {destination}")
    if missing:
        print()
        print("Captures encore manquantes (encadres en attente dans le document) :")
        for name in missing:
            print(f"   docs/captures/{name}")
    else:
        print("Toutes les captures sont en place.")
    print("A l'ouverture dans Word : Ctrl+A puis F9 pour remplir le sommaire,")
    print("la liste des figures et la liste des tableaux.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
