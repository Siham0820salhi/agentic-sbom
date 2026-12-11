"""Schémas du rapport, dessinés avec matplotlib.

Trois figures que des captures d'écran ne donneraient pas : l'architecture en couches,
le graphe d'orchestration, et la chaîne des agents. Elles sont dessinées par le code
pour rester cohérentes avec lui et se régénérer avec le rapport.

Palette sans vert, comme partout ailleurs dans le projet.
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.patches as patches  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402

INK = "#1f2937"
MUTED = "#6b7280"
LINE = "#9ca3af"
ACCENT = "#7f1d1d"
WARM = "#b45309"
COOL = "#475569"
PALE = "#e5e7eb"


def _box(axes, x, y, width, height, text, *, face="#ffffff", edge=LINE, bold=False,
         size=8.5, text_colour=INK):
    axes.add_patch(patches.FancyBboxPatch(
        (x, y), width, height, boxstyle="round,pad=0.012,rounding_size=0.02",
        linewidth=1.1, edgecolor=edge, facecolor=face))
    axes.text(x + width / 2, y + height / 2, text, ha="center", va="center",
              fontsize=size, color=text_colour,
              fontweight="bold" if bold else "normal", linespacing=1.35)


def _arrow(axes, start, end, *, colour=LINE, style="-|>", width=1.1, rad=0.0):
    axes.annotate("", xy=end, xytext=start,
                  arrowprops=dict(arrowstyle=style, color=colour, linewidth=width,
                                  connectionstyle=f"arc3,rad={rad}"))


def _canvas(figsize):
    figure, axes = plt.subplots(figsize=figsize, dpi=200)
    axes.set_xlim(0, 1)
    axes.set_ylim(0, 1)
    axes.axis("off")
    return figure, axes


def _save(figure, directory: Path, name: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    figure.savefig(path, bbox_inches="tight", facecolor="white", dpi=200)
    plt.close(figure)
    return path


# ------------------------------------------------------------------ barres
def bar_figure(labels, values, filename, title, *, directory: Path = None,
               colours=None, horizontal=True) -> Path:
    """Diagramme en barres, valeur écrite au bout de chaque barre.

    Les valeurs sont toujours écrites en texte : la figure reste lisible en noir et
    blanc, et aucune couleur ne porte à elle seule une information.
    """
    directory = directory or Path("evaluation/results/figures")
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / filename
    peak = max(values) if values and max(values) else 1
    height = max(1.6, 0.52 * len(labels) + 0.9)
    figure, axes = plt.subplots(figsize=(6.6, height), dpi=200)
    colours = colours or [ACCENT, WARM, "#92400e", COOL, "#94a3b8"][:len(labels)]

    if horizontal:
        bars = axes.barh(labels[::-1], values[::-1], color=colours[::-1], height=0.62)
        axes.set_xlim(0, peak * 1.18)
        for bar, value in zip(bars, values[::-1]):
            axes.text(bar.get_width() + peak * 0.02,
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
    axes.spines["left" if horizontal else "bottom"].set_color(LINE)
    axes.tick_params(labelsize=9, length=0)
    figure.tight_layout()
    figure.savefig(path, bbox_inches="tight", facecolor="white")
    plt.close(figure)
    return path


# ------------------------------------------------------------------ couches
def layers(directory: Path) -> Path:
    """L'architecture en couches, avec le sens autorisé des dépendances."""
    figure, axes = _canvas((6.8, 5.0))
    rows = [
        (0.90, ["cli", "worker"], "Câblage", ACCENT),
        (0.78, ["dashboard", "reporting"], "Restitution", WARM),
        (0.66, ["orchestration"], "Graphe LangGraph", WARM),
        (0.54, ["agents"], "Nœuds du graphe", COOL),
        (0.42, ["tools"], "Adaptateurs : HTTP, OSV, NVD, lockfiles, AST", COOL),
        (0.30, ["services", "insights"], "Logique pure, sans réseau ni fichier", COOL),
        (0.18, ["security"], "Portes : texte non fiable, secrets, chemins", "#92400e"),
        (0.06, ["schemas", "runtime", "config"], "Contrats de données et réglages", INK),
    ]
    for y, units, label, colour in rows:
        _box(axes, 0.03, y, 0.40, 0.085, "  ·  ".join(units), edge=colour, bold=True,
             face="#f9fafb", size=9)
        axes.text(0.46, y + 0.042, label, ha="left", va="center", fontsize=8.2,
                  color=MUTED)
    _arrow(axes, (0.015, 0.90), (0.015, 0.09), colour=LINE, style="-|>", width=1.4)
    axes.text(-0.005, 0.50, "sens autorisé des dépendances", rotation=90,
              ha="center", va="center", fontsize=7.6, color=MUTED)
    axes.text(0.03, 0.985, "Une règle d'import enfreinte fait échouer la suite de tests",
              fontsize=8, color=ACCENT, style="italic")
    return _save(figure, directory, "fig_architecture_couches.png")


# -------------------------------------------------------------------- graphe
def graph(directory: Path) -> Path:
    """Le graphe d'orchestration, avec ses trois étapes parallèles."""
    figure, axes = _canvas((7.0, 4.4))
    width, height = 0.145, 0.085

    def node(x, y, text, colour=COOL, face="#f9fafb"):
        _box(axes, x, y, width, height, text, edge=colour, face=face, size=7.4)
        return (x + width / 2, y + height / 2)

    a1 = node(0.03, 0.78, "A1\ninventaire + SBOM", ACCENT)
    plan = node(0.25, 0.78, "a2_plan")
    src1 = node(0.47, 0.88, "OSV", WARM, "#fef3c7")
    src2 = node(0.47, 0.78, "NVD", WARM, "#fef3c7")
    src3 = node(0.47, 0.68, "autres\n(ignorées)", LINE, "#f3f4f6")
    merge = node(0.70, 0.78, "a2_merge\nalias CVE")

    cons = node(0.03, 0.52, "a2_consolidate\n+ reconcile", ACCENT)
    f1 = node(0.28, 0.60, "A3  vuln. 1", WARM, "#fef3c7")
    f2 = node(0.28, 0.50, "A3  vuln. 2", WARM, "#fef3c7")
    f3 = node(0.28, 0.40, "A3  vuln. n", WARM, "#fef3c7")
    collect = node(0.52, 0.50, "a3_collect")
    r1 = node(0.74, 0.58, "A4  vuln. 1", WARM, "#fef3c7")
    r2 = node(0.74, 0.46, "A4  vuln. n", WARM, "#fef3c7")

    cons2 = node(0.03, 0.22, "a4_consolidate", ACCENT)
    human = node(0.26, 0.22, "revue humaine\n(interruption)", LINE, "#f3f4f6")
    a5 = node(0.49, 0.22, "A5  faits,\nrapport, exports", ACCENT)
    end = node(0.72, 0.22, "finalize\nstatut final", INK)

    for start, stop in ((a1, plan),):
        _arrow(axes, start, stop)
    for stop in (src1, src2, src3):
        _arrow(axes, plan, stop, colour=WARM)
        _arrow(axes, stop, merge, colour=WARM)
    for stop in (f1, f2, f3):
        _arrow(axes, cons, stop, colour=WARM)
        _arrow(axes, stop, collect, colour=WARM)
    for stop in (r1, r2):
        _arrow(axes, collect, stop, colour=WARM)
        _arrow(axes, stop, cons2, colour=WARM, rad=-0.25)
    _arrow(axes, cons2, human)
    _arrow(axes, human, a5)
    _arrow(axes, a5, end)

    axes.text(0.03, 0.955, "Étape 1 — une tâche par source de vulnérabilités",
              fontsize=8, color=WARM, fontweight="bold")
    axes.text(0.03, 0.675, "Étape 2 — une tâche par vulnérabilité (atteignabilité, "
                           "puis remédiation)", fontsize=8, color=WARM,
              fontweight="bold")
    axes.text(0.03, 0.095, "Les branches orange s'exécutent en parallèle. Un routeur "
                           "qui n'a rien à distribuer\nrenvoie malgré tout vers son "
                           "nœud de jointure : sans cela le graphe s'arrêterait en "
                           "silence.",
              fontsize=7.4, color=MUTED, style="italic")
    return _save(figure, directory, "fig_graphe.png")


# -------------------------------------------------------------------- agents
def agents(directory: Path) -> Path:
    """La chaîne des cinq agents et ce que chacun transmet au suivant."""
    figure, axes = _canvas((7.0, 2.6))
    width, height, y = 0.175, 0.34, 0.42
    labels = [
        ("A1\nGénérateur-SBOM", "fichiers de\ndépendances", ACCENT),
        ("A2\nVérificateur-CVE", "SBOM\n(composants + graphe)", WARM),
        ("A3\nÉvaluateur-\nAtteignabilité", "vulnérabilités\nvérifiées", WARM),
        ("A4\nPlanificateur-\nMise-à-Jour", "findings\n+ preuves", COOL),
        ("A5\nRestitution", "plan de\nremédiation", INK),
    ]
    positions = [0.01 + i * 0.198 for i in range(5)]
    for index, (name, incoming, colour) in enumerate(labels):
        x = positions[index]
        _box(axes, x, y, width, height, name, edge=colour, bold=True, size=8.2,
             face="#f9fafb")
        if index:
            _arrow(axes, (x - 0.021, y + height / 2), (x - 0.003, y + height / 2),
                   colour=colour, width=1.3)
            axes.text(x - 0.012, y + height + 0.045, incoming, ha="center", va="bottom",
                      fontsize=6.6, color=MUTED, linespacing=1.3)
    axes.text(0.01, 0.30, "entrée :", fontsize=7, color=MUTED)
    axes.text(0.01, 0.22, "fichiers du projet analysé", fontsize=7.4, color=INK)
    axes.text(0.80, 0.30, "sortie :", fontsize=7, color=MUTED)
    axes.text(0.80, 0.22, "JSON, CycloneDX, rapport", fontsize=7.4, color=INK)
    axes.text(0.01, 0.07,
              "Le code décide à chaque étape. Un modèle de langage, lorsqu'il est "
              "activé, ne fait qu'arbitrer entre des options\nconstruites par le code : "
              "il ne produit jamais un chiffre, un statut ni une commande exécutée.",
              fontsize=7.2, color=ACCENT, style="italic", linespacing=1.4)
    return _save(figure, directory, "fig_agents.png")


def placeholder(directory: Path, name: str, title: str, lines: list[str]) -> Path:
    """Encadré à remplacer par une capture d'écran.

    Dessiné plutôt qu'écrit en texte : la mise en page du rapport est ainsi définitive,
    et il ne reste qu'à remplacer l'image dans Word.
    """
    figure, axes = _canvas((6.6, 3.2))
    axes.add_patch(patches.FancyBboxPatch(
        (0.02, 0.05), 0.96, 0.90, boxstyle="round,pad=0.01,rounding_size=0.02",
        linewidth=1.6, edgecolor=WARM, facecolor="#fffbeb", linestyle="--"))
    axes.text(0.5, 0.80, "CAPTURE D'ÉCRAN À INSÉRER", ha="center", fontsize=11,
              fontweight="bold", color=WARM)
    axes.text(0.5, 0.68, title, ha="center", fontsize=9.5, color=INK,
              fontweight="bold")
    for index, line in enumerate(lines):
        axes.text(0.5, 0.54 - index * 0.085, line, ha="center", fontsize=8,
                  color=MUTED)
    axes.text(0.5, 0.11, "Dans Word : clic droit sur cette image → "
                         "« Modifier l'image » → choisir votre capture",
              ha="center", fontsize=7.4, color=WARM, style="italic")
    return _save(figure, directory, name)


def code_extract(directory: Path, name: str, lines: list[str], *,
                 title: str = "") -> Path:
    """Un extrait de fichier rendu en police fixe.

    Préféré à une capture d'écran pour les fichiers produits : l'image reste nette à
    l'impression, et elle se régénère avec les données plutôt que de figer un état
    ancien. Le contenu est repris tel quel du fichier, sans retouche.
    """
    height = max(1.6, 0.185 * len(lines) + (0.45 if title else 0.2))
    figure, axes = _canvas((6.6, height))
    axes.add_patch(patches.FancyBboxPatch(
        (0.01, 0.02), 0.98, 0.96, boxstyle="round,pad=0.008,rounding_size=0.02",
        linewidth=1.0, edgecolor=LINE, facecolor="#f8f9fb"))
    top = 0.90 if title else 0.94
    if title:
        axes.text(0.03, 0.955, title, ha="left", va="top", fontsize=8,
                  color=WARM, fontweight="bold")
    step = (top - 0.05) / max(1, len(lines))
    for index, line in enumerate(lines):
        axes.text(0.035, top - index * step, line, ha="left", va="top",
                  fontsize=6.8, color=INK, family="monospace")
    return _save(figure, directory, name)


def table_figure(directory: Path, name: str, headers: list[str],
                 rows: list[list[str]], widths: list[float], *,
                 title: str = "") -> Path:
    """Un tableau de données réelles, dessiné aux couleurs du rapport."""
    height = max(1.4, 0.26 * (len(rows) + 1) + (0.4 if title else 0.15))
    figure, axes = _canvas((6.6, height))
    total = sum(widths)
    bounds, cursor = [], 0.03
    for width in widths:
        share = 0.94 * width / total
        bounds.append((cursor, share))
        cursor += share

    top = 0.86 if title else 0.94
    row_height = (top - 0.04) / (len(rows) + 1)
    if title:
        axes.text(0.03, 0.97, title, ha="left", va="top", fontsize=8, color=WARM,
                  fontweight="bold")

    # Chaque cellule est tronquée à la largeur de sa colonne. Sans cela, un nom de règle
    # un peu long déborde sur la colonne voisine et rend les deux illisibles.
    def fit(text: str, share: float, size: float) -> str:
        budget = max(3, int(share * 540 / size))
        return text if len(text) <= budget else text[: budget - 1] + "…"

    axes.add_patch(patches.Rectangle((0.03, top - row_height), 0.94, row_height,
                                     facecolor=ACCENT, edgecolor="none"))
    for (x, share), header in zip(bounds, headers):
        axes.text(x + 0.006, top - row_height / 2, fit(header, share, 6.2),
                  ha="left", va="center", fontsize=6.2, color="white",
                  fontweight="bold")
    for index, row in enumerate(rows):
        y = top - (index + 2) * row_height
        if index % 2:
            axes.add_patch(patches.Rectangle((0.03, y), 0.94, row_height,
                                             facecolor=PALE, edgecolor="none"))
        for (x, share), cell in zip(bounds, row):
            axes.text(x + 0.006, y + row_height / 2, fit(str(cell), share, 6.6),
                      ha="left", va="center", fontsize=6.6, color=INK)
    return _save(figure, directory, name)


#: Captures fournies par l'auteur, utilisées si elles existent.
#: Le nom de la clé correspond à celui de l'encadré qu'elles remplacent.
REAL_SHOTS = {
    "shot_dashboard_overview": "dashboard_overview.png",
    "shot_dashboard_sbom": "dashboard_sbom.png",
    "shot_report_header": "rapport_entete.png",
    "shot_dashboard_reach": "dashboard_atteignabilite.png",
    "shot_report_remediation": "rapport_remediation.png",
    "shot_dashboard_remediation": "dashboard_remediation.png",
    "shot_cyclonedx": "sbom_cyclonedx.png",
}


def resolve(figures: dict[str, Path], captures: Path,
            generated: set[str] = frozenset()) -> tuple[dict[str, Path], list[str]]:
    """Remplace un encadré par la vraie capture lorsqu'elle est fournie.

    Renvoie aussi la liste des captures encore manquantes, pour que la construction du
    rapport le dise plutôt que de laisser croire que tout est illustré. Les figures
    déjà tirées des artefacts du projet (`generated`) ne comptent pas comme manquantes :
    elles sont illustrées, simplement pas par une capture d'écran.
    """
    resolved = dict(figures)
    missing = []
    for key, filename in REAL_SHOTS.items():
        candidate = captures / filename
        if candidate.is_file():
            resolved[key] = candidate
        elif key in figures and key not in generated:
            missing.append(filename)
    return resolved, missing


#: Analyse dont les figures de résultats sont tirées. Les données du rapport et celles
#: des figures viennent ainsi du même scan.
SOURCE_SCAN = Path("output/scans/demo")


def _wrap(value: str, width: int) -> str:
    return value if len(value) <= width else value[: width - 1] + "…"


def cyclonedx_extract(directory: Path, scan: Path = SOURCE_SCAN) -> Path | None:
    """Un bloc `vulnerabilities` réel du SBOM produit, rendu lisible.

    Renvoie None si aucune analyse n'a encore été faite : mieux vaut l'encadré
    « capture à insérer » qu'une figure inventée.
    """
    source = scan / "sbom.cdx.json"
    if not source.is_file():
        return None
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
        entry = (document.get("vulnerabilities") or [])[0]
    except (OSError, ValueError, IndexError):
        return None

    rating = (entry.get("ratings") or [{}])[0]
    analysis = entry.get("analysis") or {}
    detail = analysis.get("detail", "")
    lines = [
        '"id": ' + json.dumps(entry.get("id", "")) + ",",
        '"source": {"name": "OSV", "url": "https://osv.dev/vulnerability/'
        + entry.get("id", "") + '"},',
        '"ratings": [{"method": ' + json.dumps(rating.get("method", "")) + ",",
        '              "score": ' + str(rating.get("score")) + ", "
        '"severity": ' + json.dumps(rating.get("severity", "")) + ",",
        '              "vector": ' + json.dumps(rating.get("vector", "")) + "}],",
        '"affects": [{"ref": '
        + json.dumps((entry.get("affects") or [{}])[0].get("ref", "")) + "}],",
        '"analysis": {"state": ' + json.dumps(analysis.get("state", "")) + ",",
        '              "detail": "' + _wrap(detail, 92) + '"},',
        '"properties": [{"name": "agenticsbom:reachability",',
        '                "value": "NOT_DEMONSTRATED"},',
        '               {"name": "agenticsbom:analysis_level",',
        '                "value": "PACKAGE_LEVEL"}]',
    ]
    return code_extract(
        directory, "shot_cyclonedx.png", lines,
        title=f"{source}  —  extrait d'un bloc « vulnerabilities »")


def remediation_extract(directory: Path, scan: Path = SOURCE_SCAN) -> Path | None:
    """Le plan de remédiation réellement produit, avec la règle appliquée par ligne."""
    source = scan / "scan.json"
    if not source.is_file():
        return None
    try:
        report = json.loads(source.read_text(encoding="utf-8"))
        items = list((report.get("remediation") or {}).values())
    except (OSError, ValueError):
        return None
    if not items:
        return None

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    labels = {"CRITICAL": "Critique", "HIGH": "Élevée", "MEDIUM": "Moyenne",
              "LOW": "Faible", "UNKNOWN": "Non calculée"}
    items.sort(key=lambda i: (order.get(i["risk_priority"], 9), i["vuln_id"]))
    rows = [[_wrap(item["vuln_id"], 22),
             _wrap(item["purl"].split("/")[-1], 24),
             labels.get(item["risk_priority"], item["risk_priority"]),
             item["priority_rule"],
             item.get("recommended_version") or "aucune",
             "oui" if item["requires_human_validation"] else "non"]
            for item in items[:12]]
    return table_figure(
        directory, "shot_report_remediation.png",
        ["Avis", "Paquet", "Priorité", "Règle appliquée", "Version", "Humain"],
        rows, [19, 16, 9, 19, 7, 6],
        title=f"{source}  —  plan de remédiation ({len(items)} lignes, "
              f"{len(rows)} affichées, triées par priorité)")


def build_all(directory: Path) -> tuple[dict[str, Path], set[str]]:
    """Les figures du rapport, et celles qui viennent des artefacts réels.

    L'ordre compte : les encadrés « capture à insérer » sont dessinés d'abord, puis les
    figures tirées des artefacts réels écrasent celles qu'elles peuvent remplacer —
    elles portent le même nom de fichier.
    """
    figures = _placeholders(directory)
    generated = set()
    for key, builder in (("shot_cyclonedx", cyclonedx_extract),
                         ("shot_report_remediation", remediation_extract)):
        path = builder(directory)
        if path is not None:
            figures[key] = path
            generated.add(key)
    return figures, generated


def _placeholders(directory: Path) -> dict[str, Path]:
    return {
        "layers": layers(directory),
        "graph": graph(directory),
        "agents": agents(directory),
        "shot_dashboard_sbom": placeholder(
            directory, "shot_dashboard_sbom.png",
            "Tableau de bord — page « SBOM »",
            ["Page SBOM : qualité calculée, limites de l'inventaire",
             "et table des composants avec leur PURL"]),
        "shot_dashboard_overview": placeholder(
            directory, "shot_dashboard_overview.png",
            "Tableau de bord — page « Vue d'ensemble »",
            ["Lancer : .\\scripts\\run_dashboard.ps1",
             "Sélectionner le scan « webapp », page Vue d'ensemble",
             "Capturer les cinq indicateurs et le graphique d'atteignabilité"]),
        "shot_dashboard_reach": placeholder(
            directory, "shot_dashboard_reach.png",
            "Tableau de bord — page « Atteignabilité »",
            ["Page Atteignabilité, puis sélectionner un résultat",
             "Capturer le statut, la preuve fichier:ligne,",
             "le périmètre analysé et les limites affichées"]),
        "shot_report_header": placeholder(
            directory, "shot_report_header.png",
            "Rapport généré par l'agent 5 — en-tête et résumé exécutif",
            ["Ouvrir : output\\scans\\demo\\rapport.html",
             "Capturer l'encadré de fiabilité, les quatre tuiles",
             "et la figure « Alertes à examiner »"]),
        "shot_dashboard_remediation": placeholder(
            directory, "shot_dashboard_remediation.png",
            "Tableau de bord — page « Remédiation »",
            ["Page Remédiation : tableau des priorités",
             "avec la colonne « Règle appliquée »"]),
        "shot_report_remediation": placeholder(
            directory, "shot_report_remediation.png",
            "Rapport généré par l'agent 5 — plan de remédiation",
            ["Même fichier, section 5",
             "Capturer le tableau avec la colonne « Règle appliquée »",
             "qui rend chaque priorité auditable"]),
        "shot_cyclonedx": placeholder(
            directory, "shot_cyclonedx.png",
            "SBOM CycloneDX 1.5 produit par l'agent 5",
            ["Ouvrir : output\\scans\\demo\\sbom.cdx.json",
             "Capturer un bloc « vulnerabilities » montrant",
             "ratings, affects et analysis.state = in_triage"]),
    }


if __name__ == "__main__":
    import sys

    target = Path(sys.argv[1] if len(sys.argv) > 1
                  else "evaluation/results/figures")
    produced, generated = build_all(target)
    for name, path in produced.items():
        origine = "donnees reelles" if name in generated else ""
        print(f"{name:28} -> {path}  {origine}")
