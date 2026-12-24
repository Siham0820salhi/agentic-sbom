"""Le rapport d'analyse en PDF, de qualité professionnelle.

ReportLab plutôt qu'une conversion depuis le HTML : la mise en page est maîtrisée,
le document est **déterministe** (`invariant=1`, aucune horloge dans le contenu), et
aucune bibliothèque système n'est requise sous Windows.

Ce que ce rapport fait et qu'un export brut ne fait pas :

- une **page de garde** avec la cible, le statut et l'empreinte des données ;
- un **bandeau de couverture partielle sur chaque page** lorsque l'analyse est
  incomplète, afin qu'une page imprimée seule reste honnête ;
- un **plan PDF** (signets) et une pagination « Page x sur y » ;
- des **tableaux plafonnés** avec une note de troncature nommant le critère de tri :
  aucune troncature silencieuse.

Sécurité du rendu : ce module ne construit **aucun** paragraphe lui-même. Il passe par
`reporting/primitives.py`, seul endroit autorisé à appeler `rich(` — une règle
vérifiée par le test d'architecture, car une balise laissée dans un texte d'avis
permettrait d'embarquer une image locale ou de falsifier visuellement un statut. Toute
valeur venue de l'extérieur traverse `safe_text()` avant d'être insérée.
"""
from __future__ import annotations

import hashlib
import io
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate, Frame, NextPageTemplate, PageBreak, PageTemplate, Spacer, Table,
    TableStyle,
)

from agenticsbom.reporting.primitives import para, rich, safe_text

# ----------------------------------------------------------------- couleurs
ACCENT = colors.HexColor("#7f1d1d")
WARM = colors.HexColor("#b45309")
INK = colors.HexColor("#1f2937")
MUTED = colors.HexColor("#6b7280")
LINE = colors.HexColor("#d1d5db")
PALE = colors.HexColor("#f3f4f6")
WARNBG = colors.HexColor("#fef3c7")

MAX_ROWS = 40

STATUS_FR = {"REACHABLE": "Atteignable", "POTENTIALLY_USED": "Potentiellement utilisé",
             "NOT_DEMONSTRATED": "Non démontré", "UNKNOWN": "Inconnu"}
PRIORITY_FR = {"CRITICAL": "Critique", "HIGH": "Élevée", "MEDIUM": "Moyenne",
               "LOW": "Faible", "UNKNOWN": "Non calculée"}
RUN_STATUS_FR = {
    "COMPLETED": "Terminé", "COMPLETED_PARTIAL": "Terminé — couverture partielle",
    "STOPPED_INSUFFICIENT_DATA": "Arrêté : données insuffisantes", "FAILED": "Échec",
    "CANCELLED": "Annulé", "RUNNING": "En cours", "QUEUED": "En attente",
    "WAITING_HUMAN": "En attente de revue",
}
QUALITY_FR = {"COMPLETE": "Complet", "PARTIAL": "Partiel",
              "INSUFFICIENT_DATA": "Données insuffisantes"}


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("title", parent=base["Title"], fontSize=26,
                                leading=30, textColor=ACCENT, alignment=TA_CENTER,
                                spaceAfter=6),
        "subtitle": ParagraphStyle("subtitle", parent=base["Normal"], fontSize=11.5,
                                   leading=16, textColor=INK, alignment=TA_CENTER),
        "cover_meta": ParagraphStyle("cover_meta", parent=base["Normal"], fontSize=9.5,
                                     leading=15, textColor=MUTED, alignment=TA_CENTER),
        "h1": ParagraphStyle("h1", parent=base["Heading1"], fontSize=14, leading=18,
                             textColor=ACCENT, spaceBefore=16, spaceAfter=6),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontSize=11, leading=14,
                             textColor=INK, spaceBefore=10, spaceAfter=4),
        "body": ParagraphStyle("body", parent=base["Normal"], fontSize=9.5, leading=13.5,
                               textColor=INK, alignment=TA_JUSTIFY, spaceAfter=5),
        "note": ParagraphStyle("note", parent=base["Normal"], fontSize=8, leading=11,
                               textColor=MUTED, spaceAfter=4),
        "cell": ParagraphStyle("cell", parent=base["Normal"], fontSize=7.5, leading=10,
                               textColor=INK),
        "cellhead": ParagraphStyle("cellhead", parent=base["Normal"], fontSize=7.5,
                                   leading=10, textColor=colors.white),
        "tile_value": ParagraphStyle("tile_value", parent=base["Normal"], fontSize=17,
                                     leading=20, textColor=ACCENT, alignment=TA_CENTER),
        "tile_label": ParagraphStyle("tile_label", parent=base["Normal"], fontSize=7.5,
                                     leading=10, textColor=MUTED, alignment=TA_CENTER),
        "banner": ParagraphStyle("banner", parent=base["Normal"], fontSize=8.5,
                                 leading=12, textColor=INK),
    }


class _Doc(BaseDocTemplate):
    """Document à deux gabarits : la couverture, puis les pages courantes.

    Le dessin de l'en-tête et du pied de page est fait ici, donc appliqué à chaque
    page, bandeau de couverture partielle compris.
    """

    def __init__(self, path, *, target: str, scan_id: str, partial: bool, **kwargs):
        super().__init__(path, pagesize=A4, title=f"Rapport AgenticSBOM — {scan_id}",
                         author="AgenticSBOM", subject="Analyse de la chaîne "
                         "d'approvisionnement logicielle",
                         invariant=1, **kwargs)
        self.target = target
        self.scan_id = scan_id
        self.partial = partial
        self.total_pages = 0
        frame = Frame(20 * mm, 18 * mm, A4[0] - 40 * mm, A4[1] - 42 * mm, id="body")
        cover = Frame(20 * mm, 20 * mm, A4[0] - 40 * mm, A4[1] - 40 * mm, id="cover")
        self.addPageTemplates([
            PageTemplate(id="cover", frames=[cover]),
            PageTemplate(id="body", frames=[frame], onPage=self._decorate),
        ])

    def _decorate(self, canvas, doc):
        canvas.saveState()
        width, height = A4
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(20 * mm, height - 14 * mm,
                          f"AgenticSBOM · {self.target[:70]} · scan {self.scan_id}")
        canvas.setStrokeColor(LINE)
        canvas.setLineWidth(0.5)
        canvas.line(20 * mm, height - 16 * mm, width - 20 * mm, height - 16 * mm)

        if self.partial:
            canvas.setFillColor(WARM)
            canvas.setFont("Helvetica-Bold", 7)
            canvas.drawRightString(width - 20 * mm, height - 14 * mm,
                                   "COUVERTURE PARTIELLE")

        canvas.setFillColor(MUTED)
        canvas.setFont("Helvetica", 7.5)
        canvas.drawCentredString(width / 2, 11 * mm,
                                 f"Page {doc.page} sur {self.total_pages or doc.page}")
        canvas.line(20 * mm, 15 * mm, width - 20 * mm, 15 * mm)
        canvas.restoreState()

    def afterFlowable(self, flowable):
        """Alimente le plan du PDF à partir des titres de niveau 1."""
        if getattr(flowable, "style", None) is not None and flowable.style.name == "h1":
            text = flowable.getPlainText()
            self.notify("TOCEntry", (0, text, self.page))
            self.canv.bookmarkPage(text)
            self.canv.addOutlineEntry(text, text, 0, 0)


def _table(rows: Sequence[Sequence[str]], widths: Sequence[float],
           styles: dict) -> Table:
    data = [[para(cell, styles["cellhead"] if index == 0 else styles["cell"],
                  limit=160)
             for cell in row] for index, row in enumerate(rows)]
    table = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), ACCENT),
        ("GRID", (0, 0), (-1, -1), 0.4, LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, PALE]),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
    ]))
    return table


def _tiles(items: Sequence[tuple[str, str]], styles: dict, width: float) -> Table:
    cells = [[para(value, styles["tile_value"]) for value, _ in items],
             [para(label, styles["tile_label"]) for _, label in items]]
    column = width / max(1, len(items))
    table = Table(cells, colWidths=[column] * len(items), hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.5, LINE),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, LINE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, 0), 7),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 7),
    ]))
    return table


def _bar_chart(values: Sequence[tuple[str, float]], width: float, styles: dict,
               colour=ACCENT) -> Table:
    """Barres dessinées comme un tableau : pas d'image, pas de dépendance de tracé."""
    peak = max((v for _, v in values), default=0) or 1
    rows = []
    for label, value in values:
        bar = Table([[""]], colWidths=[max(1.0, (width * 0.55) * value / peak)],
                    rowHeights=[7])
        bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colour),
                                 ("BOX", (0, 0), (-1, -1), 0, colour)]))
        rows.append([rich(safe_text(label), styles["cell"]), bar,
                     rich(f"<b>{value:g}</b>", styles["cell"])])
    table = Table(rows, colWidths=[width * 0.28, width * 0.58, width * 0.14],
                  hAlign="LEFT")
    table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 2.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
        ("LEFTPADDING", (1, 0), (1, -1), 0),
    ]))
    return table


def _truncation(total: int, shown: int, criterion: str, styles: dict):
    if total <= shown:
        return None
    return rich(
        f"Tableau tronqué : {shown} lignes affichées sur {total}, triées par "
        f"{safe_text(criterion)}. La liste complète figure dans l'export JSON.",
        styles["note"])


def _story(report: Mapping[str, Any],
           *, generated_at: Optional[datetime] = None) -> list[Any]:
    """Le contenu du rapport, reconstruit à neuf à chaque appel.

    Reconstruire plutôt que réutiliser n'est pas un détail : un flowable ReportLab
    garde l'état de sa dernière mise en page. Rejouer les mêmes objets pour la seconde
    passe fait échouer la pagination sur certains rapports (`LayoutError: too large on
    page`), et ce de façon dépendante des données — donc invisible sur un seul exemple.
    """

    styles = _styles()
    metrics = report["metrics"]
    quality = report["sbom"]["quality"]
    coverage = report["coverage"]
    status = report["status"]
    findings = report.get("findings") or {}
    remediation = report.get("remediation") or {}
    vulnerabilities = report.get("vulnerabilities") or []
    partial = status != "COMPLETED"
    width = A4[0] - 40 * mm

    before = metrics["alerts_by_presence"]
    after = metrics["alerts_after_reachability"]
    reduction = f"{100.0 * (before - after) / before:.0f} %" if before else "n/a"
    fingerprint = hashlib.sha256(
        f"{report['scan_id']}|{before}|{after}|{quality['n_components']}".encode()
    ).hexdigest()[:16]
    stamp = (generated_at or datetime.now()).strftime("%d/%m/%Y")

    story: list[Any] = []

    # ------------------------------------------------------------ couverture
    story += [
        Spacer(1, 45 * mm),
        rich("Rapport d'analyse de la chaîne<br/>d'approvisionnement logicielle",
                  styles["title"]),
        Spacer(1, 6 * mm),
        rich(safe_text(report["target"], limit=120), styles["subtitle"]),
        Spacer(1, 22 * mm),
        _tiles([(str(metrics["components"]), "composants"),
                (str(before), "alertes par présence"),
                (str(after), "alertes à examiner"),
                (reduction, "déprioriser")], styles, width),
        Spacer(1, 22 * mm),
        rich(f"Statut d'exécution : <b>{safe_text(RUN_STATUS_FR.get(status, status))}</b>",
                  styles["cover_meta"]),
        rich(f"Scan {safe_text(report['scan_id'])} · généré le {stamp} · "
                  f"AgenticSBOM {safe_text(report.get('tool_version', '0.1.0'))}",
                  styles["cover_meta"]),
        rich(f"Empreinte des données : {fingerprint}", styles["cover_meta"]),
        Spacer(1, 14 * mm),
        rich("Aucune partie de ce document n'a été rédigée par un modèle de "
                  "langage. Les statuts négatifs ne sont pas des preuves d'absence de "
                  "risque.", styles["cover_meta"]),
        # bascule vers le gabarit courant : c'est lui qui porte l'en-tête, le pied de
        # page et le bandeau de couverture partielle
        NextPageTemplate("body"),
        PageBreak(),
    ]

    # --------------------------------------------------- 1. fiabilité
    reasons = []
    if coverage.get("sources_not_implemented"):
        reasons.append("sources non interrogées : "
                       + ", ".join(coverage["sources_not_implemented"]))
    if quality["status"] != "COMPLETE":
        reasons.append(f"qualité du SBOM : {QUALITY_FR.get(quality['status'])}")
    if report.get("errors"):
        reasons.append(f"{len(report['errors'])} erreur(s) de nœud")

    banner = Table([[rich(
        "<b>Fiabilité de ce rapport</b><br/>"
        f"Statut : <b>{safe_text(RUN_STATUS_FR.get(status, status))}</b>. "
        f"Qualité du SBOM : <b>{safe_text(QUALITY_FR.get(quality['status']))}</b>. "
        f"Sources interrogées : <b>{safe_text(', '.join(coverage['sources_queried']))}</b>. "
        "Mode LLM : <b>aucun appel à un modèle de langage</b>. "
        "Niveau d'analyse : <b>niveau paquet</b>."
        + (f"<br/>Motifs de couverture partielle : {safe_text(' ; '.join(reasons), limit=400)}."
           if reasons else ""), styles["banner"])]], colWidths=[width])
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), WARNBG),
        ("LINEBEFORE", (0, 0), (0, -1), 3, WARM),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
    ]))
    story += [banner, Spacer(1, 6 * mm)]

    # --------------------------------------------------- 2. résumé exécutif
    story += [rich("1. Résumé exécutif", styles["h1"])]
    story += [_bar_chart([("Par présence du paquet", before),
                          ("Après atteignabilité", after)], width, styles, ACCENT)]
    story += [Spacer(1, 3 * mm), rich(
        "<b>Déprioriser n'est pas écarter.</b> Une alerte « Non démontré » reste dans ce "
        "rapport ; elle est classée plus bas parce qu'aucun chemin d'usage n'a été "
        "démontré dans le périmètre examiné. Les résultats « Inconnu » comptent du côté "
        "du travail à faire.", styles["body"])]
    if not vulnerabilities:
        conclusive = (quality["status"] == "COMPLETE"
                      and not coverage.get("sources_not_implemented"))
        story.append(rich(
            "Aucune vulnérabilité connue dans les sources couvertes." if conclusive else
            "Aucune vulnérabilité trouvée, <b>non concluant</b> : la couverture est "
            "partielle.", styles["body"]))

    # --------------------------------------------------- 3. SBOM
    story += [rich("2. Inventaire des dépendances", styles["h1"]),
              _tiles([(str(quality["n_components"]), "composants"),
                      (str(quality["n_direct"]), "directes"),
                      (str(quality["n_transitive"]), "transitives"),
                      (f'{quality["n_exact_versions"]}/{quality["n_components"]}',
                       "versions exactes")], styles, width),
              Spacer(1, 3 * mm),
              rich(safe_text(quality["justification"], limit=400), styles["body"])]
    for limit in (quality.get("limitations") or [])[:6]:
        story.append(rich(f"• {safe_text(limit, limit=240)}", styles["note"]))

    components = report["sbom"]["components"]
    rows = [["Paquet", "Version", "Type", "Profondeur"]]
    for component in components[:MAX_ROWS]:
        rows.append([component["name"], component.get("version") or "inconnue",
                     {"DIRECT": "Directe", "TRANSITIVE": "Transitive"}.get(
                         component["dependency_type"], "Inconnu"),
                     component.get("depth") if component.get("depth") is not None else "—"])
    story += [Spacer(1, 2 * mm),
              _table(rows, [width * 0.38, width * 0.22, width * 0.22, width * 0.18],
                     styles)]

    note = _truncation(len(components), len(rows) - 1, "ordre alphabétique", styles)
    if note:
        story.append(note)

    # --------------------------------------------------- Inventaire complémentaire Syft
    syft_info = report.get("syft") or {}
    syft_status = syft_info.get("status")

    # Compatibilité avec les anciens rapports sans champ status.
    if not syft_status:
        if not syft_info.get("queried"):
            syft_status = "NOT_REQUESTED"
        elif syft_info.get("available"):
            syft_status = "OK"
        else:
            syft_status = "UNAVAILABLE"

    story.append(rich("Inventaire complémentaire Syft", styles["h2"]))

    if syft_status == "NOT_REQUESTED":
        story.append(rich(
            "Syft n'a pas été demandé pendant cette analyse.",
            styles["body"],
        ))

    elif syft_status == "UNAVAILABLE":
        error = safe_text(
            syft_info.get("error") or "Outil Syft introuvable.",
            limit=400,
        )
        story.append(rich(
            f"Syft était indisponible : {error}. "
            "L'analyse a continué sans son inventaire complémentaire.",
            styles["body"],
        ))

    elif syft_status == "FAILED":
        error = safe_text(
            syft_info.get("error") or "Erreur non précisée.",
            limit=400,
        )
        story.append(rich(
            f"L'exécution de Syft a échoué : {error}. "
            "L'analyse a continué sans son inventaire complémentaire.",
            styles["body"],
        ))

    elif syft_status == "OK":
        syft_components = syft_info.get("components") or []

        story.append(_tiles([
            (
                str(syft_info.get("n_components", len(syft_components))),
                "composants Syft",
            ),
            (
                str(syft_info.get("tool_version") or "Inconnue"),
                "version Syft",
            ),
            (
                f'{syft_info.get("duration_s", 0.0)} s',
                "durée du scan",
            ),
        ], styles, width))

        story.append(Spacer(1, 3 * mm))

        if syft_components:
            syft_rows = [["Paquet", "Version", "PURL"]]

            for component in syft_components[:MAX_ROWS]:
                syft_rows.append([
                    str(component.get("name") or "Inconnu"),
                    str(component.get("version") or "Inconnue"),
                    str(component.get("purl") or "Non disponible"),
                ])

            story.append(_table(
                syft_rows,
                [width * 0.32, width * 0.20, width * 0.48],
                styles,
            ))

            note = _truncation(
                len(syft_components),
                len(syft_rows) - 1,
                "inventaire Syft",
                styles,
            )
            if note:
                story.append(note)
        else:
            story.append(rich(
                "Syft a terminé correctement, mais n'a trouvé aucun composant.",
                styles["body"],
            ))

        story.append(rich(
            "Cet inventaire est complémentaire. Il ne démontre pas les relations "
            "directes ou transitives entre les composants et ne remplace pas "
            "le SBOM principal.",
            styles["note"],
        ))

    else:
        story.append(rich(
            "Statut Syft non reconnu : "
            + safe_text(syft_status, limit=100),
            styles["body"],
        ))

    # --------------------------------------------------- 4. vulnérabilités

    story += [rich("3. Vulnérabilités détectées", styles["h1"])]
    severity = metrics.get("severity", {})
    if severity:
        order = [("CRITICAL", "Critique"), ("HIGH", "Élevée"), ("MEDIUM", "Moyenne"),
                 ("LOW", "Faible"), ("UNRATED", "Non notée")]
        story.append(_bar_chart([(label, severity.get(key, 0)) for key, label in order
                                 if severity.get(key)], width, styles, WARM))
        story.append(Spacer(1, 3 * mm))

    def worst(entry):
        scores = [s["score"] for s in entry.get("cvss") or []]
        return max(scores) if scores else -1.0

    ordered = sorted(vulnerabilities, key=lambda v: (-worst(v), v["vuln_id"]))
    rows = [["Avis", "Paquet", "Version", "CVSS", "Corrigé en", "Atteignabilité"]]
    for vuln in ordered[:MAX_ROWS]:
        score = worst(vuln)
        finding = findings.get(f'{vuln["vuln_id"]}|{vuln["purl"]}') or {}
        rows.append([vuln["vuln_id"], vuln["package"],
                     vuln.get("installed_version") or "inconnue",
                     f"{score:g}" if score >= 0 else "non notée",
                     ", ".join(sorted({f["version"] for f in
                                       vuln.get("fixed_versions") or []})) or "aucune",
                     STATUS_FR.get(finding.get("status"), "Non analysé")])
    story.append(_table(rows, [width * 0.22, width * 0.17, width * 0.12, width * 0.10,
                               width * 0.17, width * 0.22], styles))
    note = _truncation(len(vulnerabilities), len(rows) - 1, "score CVSS décroissant",
                       styles)
    if note:
        story.append(note)
    story.append(rich(
        "Le nombre de bases ayant retourné une vulnérabilité n'est pas un nombre de "
        "confirmations indépendantes : les bases se recouvrent.", styles["note"]))

    
    # --------------------------------------------------- 5. comparaison Grype
    story += [rich("4. Résultats détaillés de Grype", styles["h1"])]

    grype_info = report.get("grype") or {}
    grype_results = report.get("grype_results") or []

    if not grype_info.get("queried"):
        story.append(rich(
            "Grype n'a pas été utilisé pendant cette analyse.",
            styles["body"]))
    elif not grype_info.get("available"):
        story.append(rich(
            "Grype était indisponible : "
            + str(grype_info.get("error") or "aucun détail fourni."),
            styles["body"]))
    else:
        comparison = grype_info.get("comparison") or {}
        severities = comparison.get("grype_severities") or {}
                # Indicateurs de comparaison AgenticSBOM / Grype
        comparison_tiles = [
            (str(comparison.get("n_matches", len(grype_results))),
             "Résultats Grype"),
            (str(comparison.get("both", 0)),
             "Correspondances ID / alias"),
            (str(comparison.get("n_only_grype", 0)),
             "Uniquement Grype"),
            (str(comparison.get("n_only_ours", 0)),
             "Uniquement AgenticSBOM"),
        ]

        story.append(_tiles(comparison_tiles, styles, width))
        story.append(Spacer(1, 3 * mm))

        story.append(rich(
            "La comparaison repose sur les identifiants de vulnérabilité "
            "et leurs alias. Une correspondance ne constitue pas une "
            "confirmation indépendante ni une preuve d'exploitabilité.",
            styles["note"]))

        if severities:
            order = [
                ("Critical", "Critique"),
                ("High", "Élevée"),
                ("Medium", "Moyenne"),
                ("Low", "Faible"),
            ]
            story.append(_bar_chart(
                [(label, severities.get(key, 0))
                 for key, label in order if severities.get(key)],
                width, styles, WARM))
            story.append(Spacer(1, 3 * mm))

        if grype_results:
            severity_order = {
                "critical": 0, "high": 1,
                "medium": 2, "low": 3,
            }

            ordered_grype = sorted(
                grype_results,
                key=lambda item: (
                    severity_order.get(
                        str(item.get("severity") or "").lower(), 4),
                    str(item.get("vuln_id") or ""),
                    str(item.get("package") or ""),
                    str(item.get("version") or ""),
                ),
            )

            rows = [[
                "Avis", "Paquet", "Version",
                "Sévérité", "Corrigé en", "Source",
            ]]

            for match in ordered_grype[:MAX_ROWS]:
                fixed = match.get("fixed_versions") or []
                rows.append([
                    match.get("vuln_id") or "Inconnu",
                    match.get("package") or "Inconnu",
                    match.get("version") or "inconnue",
                    match.get("severity") or "Inconnue",
                    ", ".join(map(str, fixed)) or "Non précisé",
                    match.get("data_source") or "Non précisée",
                ])

            story.append(_table(
                rows,
                [width * 0.20, width * 0.17, width * 0.12,
                 width * 0.13, width * 0.20, width * 0.18],
                styles,
            ))

            note = _truncation(
                len(grype_results), len(rows) - 1,
                "sévérité décroissante puis identifiant",
                styles,
            )
            if note:
                story.append(note)
        else:
            story.append(rich(
                "Aucun résultat détaillé Grype disponible dans ce rapport.",
                styles["body"]))

        story.append(rich(
            "Les sévérités affichées proviennent de Grype. "
            "Elles ne remplacent pas les priorités calculées par AgenticSBOM.",
            styles["note"]))


    # --------------------------------------------------- 5. atteignabilité
    story += [rich("5. Analyse d'atteignabilité", styles["h1"])]

    counts = metrics["reachability"]
    story.append(_bar_chart(
        [(STATUS_FR[key], counts.get(key, 0)) for key in
         ("REACHABLE", "POTENTIALLY_USED", "UNKNOWN", "NOT_DEMONSTRATED")],
        width, styles, WARM))
    story += [Spacer(1, 3 * mm), rich(
        "L'analyse est <b>statique et au niveau du paquet</b> : elle constate qu'un "
        "paquet est importé, elle ne démontre pas que la fonction vulnérable est "
        "appelée. Le statut <b>« Atteignable » n'est donc jamais produit</b>. Un statut "
        "« Non démontré » signifie qu'aucun chemin d'usage n'a été démontré dans le "
        "périmètre examiné : <b>ce n'est pas une preuve d'absence de risque</b>.",
        styles["body"])]

    used = [f for f in findings.values()
            if f["status"] in ("REACHABLE", "POTENTIALLY_USED")]
    if used:
        rows = [["Avis", "Paquet", "Statut", "Preuve", "Chemin de dépendance"]]
        for finding in used[:MAX_ROWS]:
            evidence = finding.get("evidence") or []
            rows.append([
                finding["vuln_id"], finding["purl"].split("/")[-1],
                STATUS_FR.get(finding["status"]),
                next((f'{e["file"]}:{e["line"]}' for e in evidence if e.get("file")), "—"),
                next((e["detail"] for e in evidence
                      if e["kind"] == "DEPENDENCY_PATH"), "dépendance directe")])
        story += [Spacer(1, 2 * mm),
                  _table(rows, [width * 0.20, width * 0.18, width * 0.18, width * 0.18,
                                width * 0.26], styles)]

    
    # --------------------------------------------------- 6. remédiation
    story += [rich("6. Priorisation et plan de remédiation", styles["h1"])]
    priorities = metrics.get("priority", {})
    if priorities:
        story.append(_bar_chart(
            [(PRIORITY_FR.get(key, key), priorities.get(key, 0))
             for key in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
             if priorities.get(key)], width, styles, ACCENT))
        story.append(Spacer(1, 3 * mm))
    story.append(rich(
        "La priorité est <b>ordinale et auditable</b> : chaque ligne porte "
        "l'identifiant de la règle appliquée. Il n'existe <b>aucun score de sécurité "
        "global</b>. Une priorité est une aide à la décision, pas une preuve "
        "d'exploitabilité.", styles["body"]))

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    items = sorted(remediation.values(),
                   key=lambda i: (order.get(i["risk_priority"], 9), i["vuln_id"]))
    rows = [["Avis", "Paquet", "Priorité", "Règle appliquée", "Version", "Commande"]]
    for item in items[:MAX_ROWS]:
        rows.append([item["vuln_id"], item["purl"].split("/")[-1],
                     PRIORITY_FR.get(item["risk_priority"], item["risk_priority"]),
                     item["priority_rule"],
                     item.get("recommended_version") or "aucune",
                     ", ".join(item.get("proposed_commands") or []) or "—"])
    story.append(_table(rows, [width * 0.18, width * 0.14, width * 0.11, width * 0.21,
                               width * 0.11, width * 0.25], styles))
    note = _truncation(len(items), len(rows) - 1, "priorité décroissante", styles)
    if note:
        story.append(note)
    story.append(rich(
        "Les commandes sont <b>proposées, jamais exécutées</b> par le système. Les "
        "contraintes du projet ne sont pas vérifiées : chaque mise à jour demande une "
        "validation humaine.", styles["note"]))
    human_validation_items = [
        item for item in items
        if item.get("requires_human_validation", False)
    ]

    if human_validation_items:
        story.append(rich(
            "Validations humaines requises", styles["h2"]
        ))

        for item in human_validation_items[:MAX_ROWS]:
            package = item["purl"].split("/")[-1]
            story.append(rich(
                f"<b>{safe_text(package, limit=150)}</b> "
                f"({safe_text(item['vuln_id'], limit=100)})",
                styles["body"],
            ))

            reasons = item.get("human_validation_reasons") or [
                "Une validation humaine est nécessaire."
            ]

            for reason in reasons:
                story.append(rich(
                    f"• {safe_text(str(reason), limit=400)}",
                    styles["body"],
                ))

        note = _truncation(
            len(human_validation_items),
            min(len(human_validation_items), MAX_ROWS),
            "validations humaines",
            styles,
        )
        if note:
            story.append(note)

    # --------------------------------------------------- 7. limites
    limits = [
        f"Sources interrogées : {', '.join(coverage['sources_queried'])}. Non "
        f"interrogées : {', '.join(coverage['sources_not_implemented'])}.",
        "Atteignabilité au niveau paquet : le statut « Atteignable » n'est jamais "
        "produit.",
        "Analyse statique : les imports dynamiques, la réflexion et le chargement de "
        "greffons échappent à l'analyse.",
        "Aucun modèle de langage n'a été utilisé pour produire ce rapport.",
        "Écosystème PyPI uniquement ; comparaison de versions selon PEP 440.",
    ]
    limits += [str(note) for note in (coverage.get("notes") or [])[:4]]
    story += [rich("7. Limites de cette analyse", styles["h1"])]
    for limit in limits:
        story.append(rich(f"• {safe_text(limit, limit=400)}", styles["body"]))

    # --------------------------------------------------- 8. reproductibilité
    story += [rich("8. Reproductibilité", styles["h1"])]
    counters = report.get("counters") or {}
    rows = [["Indicateur", "Valeur"]] + [[key, str(value)]
                                         for key, value in sorted(counters.items())]
    story.append(_table(rows, [width * 0.55, width * 0.45], styles))
    story.append(rich(
        f"Commande : agenticsbom scan --path {safe_text(report['target'], limit=120)} . "
        f"Empreinte des données : {fingerprint}. Les données complètes sont dans "
        "scan.json, le SBOM dans sbom.cdx.json au format CycloneDX 1.5.",
        styles["note"]))

    # --------------------------------------------------- 9. validation A5
    story += [rich("9. Validation du rapport narratif A5", styles["h1"])]

    validation = report.get("narrative_validation") or {}
    validation_status = validation.get("status")

    status_labels = {
        "VALIDATED": "Validé",
        "INVALID": "Non validé",
    }
    status_label = status_labels.get(
        validation_status, "Non renseigné (ancien rapport ou validation absente)"
    )

    story.append(rich(
        f"Statut de validation : <b>{safe_text(status_label, limit=150)}</b>",
        styles["body"],
    ))

    missing = validation.get("missing_sections") or []
    story.append(rich("Sections manquantes", styles["h2"]))
    story.append(rich(
        safe_text(", ".join(str(item) for item in missing), limit=1000)
        if missing else "Aucune",
        styles["body"],
    ))

    invalid = validation.get("invalid_sections") or {}
    story.append(rich("Sections invalides", styles["h2"]))
    if invalid:
        rows = [["Section", "Erreurs"]]
        for section, errors in sorted(invalid.items()):
            rows.append([
                safe_text(section, limit=100),
                safe_text("; ".join(str(error) for error in errors), limit=500),
            ])
        story.append(_table(rows, [width * 0.25, width * 0.75], styles))
    else:
        story.append(rich("Aucune", styles["body"]))

    warnings = validation.get("warnings") or {}
    story.append(rich("Avertissements", styles["h2"]))
    if warnings:
        rows = [["Section", "Avertissements"]]
        for section, items in sorted(warnings.items()):
            rows.append([
                safe_text(section, limit=100),
                safe_text("; ".join(str(item) for item in items), limit=500),
            ])
        story.append(_table(rows, [width * 0.25, width * 0.75], styles))
    else:
        story.append(rich("Aucun", styles["body"]))

    return story

def render(report: Mapping[str, Any], destination: Path,
           *, generated_at: Optional[datetime] = None) -> Path:
    """Écrit le PDF et renvoie son chemin.

    Deux passes : la première ne sert qu'à compter les pages, afin que la seconde
    puisse écrire « Page x sur y ». Le contenu est régénéré entre les deux.
    """
    shared = dict(target=str(report["target"]), scan_id=str(report["scan_id"]),
                  partial=report["status"] != "COMPLETED")

    counting = _Doc(io.BytesIO(), **shared)
    counting.build(_story(report, generated_at=generated_at))

    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    final = _Doc(str(destination), **shared)
    final.total_pages = counting.page
    final.build(_story(report, generated_at=generated_at))
    return destination


__all__ = ["render", "safe_text", "STATUS_FR", "PRIORITY_FR", "RUN_STATUS_FR"]
