"""Produit PRESENTATION.pptx à partir des résultats réels.

    python scripts/build_presentation.py

Même règle que pour le rapport : aucun chiffre n'est saisi à la main. Tous viennent de
`evaluation/results/`, de sorte qu'une analyse relancée met la soutenance à jour.

Le texte des diapositives et les notes de l'orateur vivent dans
`presentation_content.py` ; ce fichier ne s'occupe que de la mise en page.

Choix de conception :

- **Fond clair.** Un vidéoprojecteur de salle de cours délave les fonds sombres, et
  l'on ne sait jamais à l'avance sur quel matériel on passe.
- **Aucune teinte verte**, y compris ici : c'est la même règle que dans le produit,
  parce que le vert se lit « sans danger » et que ce système ne produit jamais cette
  conclusion.
- **Les notes de l'orateur sont dans le fichier**, pas sur les diapositives. Une
  diapositive qui contient tout ce qu'il faut dire se fait lire par le public au lieu
  d'être écoutée.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Emu, Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from presentation_content import slides  # noqa: E402

# ------------------------------------------------------------------ palette
ACCENT = RGBColor(0x7F, 0x1D, 0x1D)
WARM = RGBColor(0xB4, 0x53, 0x09)
INK = RGBColor(0x1F, 0x29, 0x37)
MUTED = RGBColor(0x6B, 0x72, 0x80)
LINE = RGBColor(0xD1, 0xD5, 0xDB)
PALE = RGBColor(0xF3, 0xF4, 0xF6)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

W, H = Inches(13.333), Inches(7.5)
MARGIN = Inches(0.9)
BODY_W = W - 2 * MARGIN

FONT = "Calibri"
AUTHOR = "Yassine Salhi"


# ------------------------------------------------------------------ données
def gather() -> dict:
    """Les chiffres de la soutenance, relus dans les résultats du pipeline."""
    reports = []
    for path in sorted((ROOT / "evaluation" / "results").glob("*.json")):
        reports.append(json.loads(path.read_text(encoding="utf-8")))
    if not reports:
        raise SystemExit("Aucun résultat. Lancez d'abord : "
                         "python evaluation/run_evaluation.py")
    before = sum(r["metrics"]["alerts_by_presence"] for r in reports)
    after = sum(r["metrics"]["alerts_after_reachability"] for r in reports)
    webapp = next((r for r in reports if r["scan_id"] == "webapp"), reports[0])
    return {
        "before": before,
        "after": after,
        "reduction": 100.0 * (before - after) / before if before else 0.0,
        "projects": len(reports),
        "tests": count_tests(),
        "modules": len([p for p in (ROOT / "src" / "agenticsbom").rglob("*.py")
                        if p.name != "__init__.py"]),
        "webapp": {"before": webapp["metrics"]["alerts_by_presence"],
                   "after": webapp["metrics"]["alerts_after_reachability"],
                   "components": webapp["metrics"]["components"]},
        "locked": locked_figures(),
        "distinct": distinct_figures(reports),
    }


def locked_figures() -> dict:
    """Les chiffres du corpus verrouille : le seul a porter un graphe transitif."""
    dossier = ROOT / "evaluation" / "results_locked"
    rapports = ([json.loads(f.read_text(encoding="utf-8"))
                 for f in sorted(dossier.glob("*.json"))] if dossier.is_dir() else [])
    totaux = {"DIRECT": [0, 0], "TRANSITIVE": [0, 0]}
    for rapport in rapports:
        split = rapport["metrics"].get("by_dependency_type") or {}
        for famille in totaux:
            entree = split.get(famille) or {}
            totaux[famille][0] += entree.get("alerts", 0)
            totaux[famille][1] += entree.get("still_to_examine", 0)
    chiffres = {"projects": len(rapports)}
    for famille, prefixe in (("DIRECT", "direct"), ("TRANSITIVE", "transitive")):
        alertes, restant = totaux[famille]
        chiffres[f"{prefixe}_alerts"] = alertes
        chiffres[f"{prefixe}_remaining"] = restant
        chiffres[f"{prefixe}_reduction"] = (100.0 * (alertes - restant) / alertes
                                            if alertes else 0.0)
    return chiffres


def distinct_figures(reports: list[dict]) -> dict:
    """Avis rapportes contre vulnerabilites distinctes."""
    rapportes = sum((r["metrics"].get("distinct_vulnerabilities") or {}).get("reported", 0)
                    for r in reports)
    distincts = sum((r["metrics"].get("distinct_vulnerabilities") or {}).get("distinct", 0)
                    for r in reports)
    return {"reported": rapportes, "distinct": distincts,
            "share": 100.0 * (rapportes - distincts) / rapportes if rapportes else 0.0}


def count_tests() -> int:
    try:
        out = subprocess.run([str(ROOT / ".venv/Scripts/python.exe"), "-m", "pytest",
                              "--collect-only", "-q"], capture_output=True, text=True,
                             cwd=str(ROOT), timeout=300).stdout
        return sum(1 for line in out.splitlines() if "::" in line)
    except Exception:
        return 0


# ------------------------------------------------------- briques de mise en page
def blank(prs: Presentation):
    return prs.slides.add_slide(prs.slide_layouts[6])


def rect(slide, x, y, cx, cy, fill=None, line=None, width=Pt(1)):
    from pptx.enum.shapes import MSO_SHAPE
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, x, y, cx, cy)
    shape.shadow.inherit = False
    if fill is None:
        shape.fill.background()
    else:
        shape.fill.solid()
        shape.fill.fore_color.rgb = fill
    if line is None:
        shape.line.fill.background()
    else:
        shape.line.color.rgb = line
        shape.line.width = width
    return shape


def textbox(slide, x, y, cx, cy):
    box = slide.shapes.add_textbox(x, y, cx, cy)
    frame = box.text_frame
    frame.word_wrap = True
    frame.margin_left = frame.margin_right = 0
    frame.margin_top = frame.margin_bottom = 0
    return frame


def write(frame, text, *, size=18, colour=INK, bold=False, align=PP_ALIGN.LEFT,
          space_after=6, first=False, line_spacing=1.1):
    """Écrit un paragraphe, en interprétant `**gras**`.

    Le gras est écrit dans le texte plutôt que passé en paramètre : une phrase dont
    seuls trois mots comptent se lit en un coup d'œil, et c'est ce qu'on demande à une
    diapositive.
    """
    para = frame.paragraphs[0] if first else frame.add_paragraph()
    para.alignment = align
    para.space_after = Pt(space_after)
    para.line_spacing = line_spacing
    for morceau, fort in decoupe_gras(text):
        run = para.add_run()
        run.text = morceau
        run.font.size = Pt(size)
        run.font.name = FONT
        run.font.color.rgb = colour
        run.font.bold = bold or fort
    return para


def decoupe_gras(text: str) -> list[tuple[str, bool]]:
    morceaux = []
    for part in re.split(r"(\*\*[^*]+\*\*)", text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            morceaux.append((part[2:-2], True))
        else:
            morceaux.append((part, False))
    return morceaux


def titre(slide, text, *, numero=None, total=None):
    """Le bandeau de titre, identique sur toutes les diapositives de contenu."""
    frame = textbox(slide, MARGIN, Inches(0.55), BODY_W - Inches(1.2), Inches(0.8))
    write(frame, text, size=30, colour=ACCENT, bold=True, first=True, space_after=0)
    rect(slide, MARGIN, Inches(1.33), Inches(1.6), Pt(3), fill=WARM)
    if numero is not None:
        pied = textbox(slide, W - MARGIN - Inches(1.2), Inches(0.62),
                       Inches(1.2), Inches(0.4))
        write(pied, f"{numero} / {total}", size=11, colour=LINE,
              align=PP_ALIGN.RIGHT, first=True, space_after=0)


def aspect(chemin: Path) -> float:
    """Largeur sur hauteur de l'image."""
    from PIL import Image
    with Image.open(chemin) as im:
        return im.size[0] / im.size[1]


def image_fit(slide, chemin: Path, x, y, cx, cy):
    """Insère une image en la contenant dans la boîte, sans la déformer."""
    from PIL import Image
    with Image.open(chemin) as im:
        iw, ih = im.size
    ratio = min(cx / iw, cy / ih)
    w, h = int(iw * ratio), int(ih * ratio)
    slide.shapes.add_picture(str(chemin), int(x + (cx - w) / 2),
                             int(y + (cy - h) / 2), w, h)


def table(slide, headers, rows, widths, x, y, cx, *, size=14):
    """Un tableau dessiné à la main : les tableaux natifs PowerPoint sont rigides."""
    total = sum(widths)
    colonnes = [cx * w / total for w in widths]
    hauteur_entete = Inches(0.45)

    rect(slide, x, y, cx, hauteur_entete, fill=ACCENT)
    curseur = x
    for largeur, entete in zip(colonnes, headers):
        frame = textbox(slide, int(curseur + Inches(0.12)), int(y + Inches(0.08)),
                        int(largeur - Inches(0.24)), int(hauteur_entete))
        write(frame, entete, size=size, colour=WHITE, bold=True, first=True,
              space_after=0)
        curseur += largeur

    ligne_y = y + hauteur_entete
    for index, row in enumerate(rows):
        lignes_max = max(estime_lignes(cell, largeur, size)
                         for cell, largeur in zip(row, colonnes))
        hauteur = Inches(0.1) + Pt(size * 1.35) * lignes_max + Inches(0.12)
        if index % 2 == 0:
            rect(slide, x, int(ligne_y), cx, int(hauteur), fill=PALE)
        rect(slide, x, int(ligne_y + hauteur), cx, Pt(0.75), fill=LINE)
        curseur = x
        for cell, largeur in zip(row, colonnes):
            frame = textbox(slide, int(curseur + Inches(0.12)),
                            int(ligne_y + Inches(0.09)),
                            int(largeur - Inches(0.24)), int(hauteur))
            write(frame, cell, size=size, first=True, space_after=0, line_spacing=1.05)
            curseur += largeur
        ligne_y += hauteur
    return ligne_y


def estime_lignes(texte: str, largeur_emu: int, size: int) -> int:
    """Combien de lignes ce texte occupera dans cette largeur.

    Approximation volontaire : elle sert à réserver la hauteur d'une ligne de tableau.
    Un caractère de Calibri fait environ 0,5 fois la taille de la police.
    """
    par_ligne = max(8, int(Emu(largeur_emu).inches * 72 / (size * 0.5)))
    lignes = 0
    for bloc in texte.split("\n"):
        lignes += max(1, -(-len(bloc) // par_ligne))
    return lignes


def notes(slide, texte: str):
    slide.notes_slide.notes_text_frame.text = texte


# ------------------------------------------------------------ mises en page
def page_title(prs, s, **_):
    slide = blank(prs)
    rect(slide, 0, 0, W, Inches(2.4), fill=ACCENT)
    frame = textbox(slide, MARGIN, Inches(0.85), BODY_W, Inches(1.2))
    write(frame, s["title"], size=54, colour=WHITE, bold=True, first=True, space_after=4)
    write(frame, s["subtitle"], size=20, colour=RGBColor(0xF3, 0xD5, 0xD5))

    rect(slide, MARGIN, Inches(3.15), Pt(3), Inches(1.05), fill=WARM)
    frame = textbox(slide, MARGIN + Inches(0.28), Inches(3.2),
                    BODY_W - Inches(1.5), Inches(1.1))
    write(frame, "Does reachability analysis improve the prioritization of transitive "
                 "dependency vulnerabilities compared with package-presence-based "
                 "detection alone ?",
          size=17, colour=MUTED, first=True, space_after=0, line_spacing=1.3)

    frame = textbox(slide, MARGIN, Inches(5.1), BODY_W, Inches(0.8))
    write(frame, AUTHOR, size=24, colour=INK, bold=True, first=True, space_after=2)
    frame = textbox(slide, MARGIN, H - Inches(1.3), BODY_W, Inches(0.7))
    write(frame, s["meta"], size=14, colour=MUTED, first=True, space_after=0)
    return slide


def page_agenda(prs, s, **kw):
    slide = blank(prs)
    titre(slide, s["title"], **kw)
    y = Inches(1.9)
    for index, (gras, suite) in enumerate(s["items"], start=1):
        rect(slide, MARGIN, int(y), Inches(0.42), Inches(0.42), fill=PALE)
        frame = textbox(slide, MARGIN, int(y + Inches(0.06)), Inches(0.42), Inches(0.4))
        write(frame, str(index), size=14, colour=ACCENT, bold=True,
              align=PP_ALIGN.CENTER, first=True, space_after=0)
        frame = textbox(slide, MARGIN + Inches(0.75), int(y),
                        BODY_W - Inches(0.75), Inches(0.55))
        para = write(frame, gras, size=20, bold=True, first=True, space_after=0)
        run = para.add_run()
        run.text = "   —   " + suite
        run.font.size = Pt(15)
        run.font.name = FONT
        run.font.color.rgb = MUTED
        y += Inches(0.82)
    return slide


def page_stat(prs, s, **kw):
    slide = blank(prs)
    titre(slide, s["title"], **kw)
    rect(slide, MARGIN, Inches(1.9), Inches(4.3), Inches(3.0), fill=PALE)
    frame = textbox(slide, MARGIN, Inches(2.3), Inches(4.3), Inches(1.3))
    write(frame, s["stat"], size=100, colour=ACCENT, bold=True,
          align=PP_ALIGN.CENTER, first=True, space_after=0)
    frame = textbox(slide, MARGIN + Inches(0.35), Inches(3.85), Inches(3.6), Inches(0.9))
    write(frame, s["stat_label"], size=14, colour=MUTED, align=PP_ALIGN.CENTER,
          first=True, space_after=0, line_spacing=1.25)

    x = MARGIN + Inches(4.9)
    frame = textbox(slide, x, Inches(1.95), BODY_W - Inches(4.9), Inches(4.8))
    for index, item in enumerate(s["bullets"]):
        write(frame, "•  " + item, size=18, first=(index == 0), space_after=22,
              line_spacing=1.2)
    return slide


def page_quote(prs, s, **kw):
    slide = blank(prs)
    titre(slide, s["title"], **kw)
    rect(slide, MARGIN, Inches(1.9), BODY_W, Inches(1.6), fill=PALE)
    rect(slide, MARGIN, Inches(1.9), Pt(4), Inches(1.6), fill=ACCENT)
    frame = textbox(slide, MARGIN + Inches(0.45), Inches(2.15),
                    BODY_W - Inches(0.9), Inches(1.2))
    write(frame, s["quote"], size=21, colour=INK, bold=True, first=True,
          space_after=0, line_spacing=1.25)

    frame = textbox(slide, MARGIN, Inches(3.9), BODY_W, Inches(2.0))
    for index, item in enumerate(s["bullets"]):
        write(frame, "•  " + item, size=18, first=(index == 0), space_after=14)
    frame = textbox(slide, MARGIN, H - Inches(1.25), BODY_W, Inches(0.5))
    write(frame, s["footer"], size=14, colour=WARM, bold=True, first=True, space_after=0)
    return slide


def page_table(prs, s, **kw):
    slide = blank(prs)
    titre(slide, s["title"], **kw)
    table(slide, s["headers"], s["rows"], s["widths"], MARGIN, Inches(1.95), BODY_W)
    return slide


def page_figure(prs, s, **kw):
    """Figure et commentaire.

    La disposition suit le format de l'image : une figure large placée dans une colonne
    étroite devient illisible au vidéoprojecteur. Au-delà d'un rapport de deux, elle
    prend donc toute la largeur et le commentaire passe dessous.
    """
    slide = blank(prs)
    titre(slide, s["title"], **kw)
    chemin = ROOT / s["image"]

    if aspect(chemin) > 2.0:
        image_fit(slide, chemin, MARGIN, Inches(1.75), int(BODY_W), Inches(3.9))
        frame = textbox(slide, MARGIN, Inches(5.85), BODY_W, Inches(1.4))
        for index, item in enumerate(s["bullets"]):
            write(frame, "•  " + item, size=17, first=(index == 0), space_after=14,
                  line_spacing=1.2)
        return slide

    largeur_image = BODY_W * 0.56
    image_fit(slide, chemin, MARGIN, Inches(1.75), int(largeur_image), Inches(5.2))
    x = MARGIN + int(largeur_image) + Inches(0.45)
    frame = textbox(slide, int(x), Inches(2.05), int(W - x - MARGIN), Inches(4.8))
    for index, item in enumerate(s["bullets"]):
        write(frame, "•  " + item, size=18, first=(index == 0), space_after=20,
              line_spacing=1.2)
    return slide


def page_bullets(prs, s, **kw):
    slide = blank(prs)
    titre(slide, s["title"], **kw)
    y = Inches(1.85)
    if s.get("lead"):
        frame = textbox(slide, MARGIN, int(y), BODY_W, Inches(0.6))
        write(frame, s["lead"], size=20, colour=WARM, bold=True, first=True,
              space_after=0, line_spacing=1.15)
        y += Inches(0.95)
    frame = textbox(slide, MARGIN, int(y), BODY_W, int(H - y - Inches(0.6)))
    for index, item in enumerate(s["bullets"]):
        write(frame, "•  " + item, size=18, first=(index == 0), space_after=19,
              line_spacing=1.25)
    return slide


def page_demo(prs, s, **kw):
    slide = blank(prs)
    titre(slide, s["title"], **kw)
    frame = textbox(slide, MARGIN, Inches(1.85), BODY_W, Inches(0.5))
    write(frame, "Trois minutes — projet réel, données OSV en direct", size=19,
          colour=WARM, bold=True, first=True, space_after=0)
    y = Inches(2.6)
    for numero, titre_etape, detail in s["steps"]:
        rect(slide, MARGIN, int(y), Inches(0.5), Inches(0.5), fill=ACCENT)
        frame = textbox(slide, MARGIN, int(y + Inches(0.08)), Inches(0.5), Inches(0.4))
        write(frame, numero, size=18, colour=WHITE, bold=True, align=PP_ALIGN.CENTER,
              first=True, space_after=0)
        frame = textbox(slide, MARGIN + Inches(0.85), int(y),
                        BODY_W - Inches(0.85), Inches(0.75))
        write(frame, titre_etape, size=20, bold=True, first=True, space_after=2)
        write(frame, detail, size=14, colour=MUTED, space_after=0)
        y += Inches(1.0)
    return slide


def page_result(prs, s, **kw):
    slide = blank(prs)
    titre(slide, s["title"], **kw)
    image_fit(slide, ROOT / s["image"], MARGIN, Inches(1.95),
              int(BODY_W * 0.58), Inches(3.5))

    x = MARGIN + int(BODY_W * 0.58) + Inches(0.5)
    cx = int(W - x - MARGIN)
    rect(slide, int(x), Inches(2.0), cx, Inches(2.4), fill=ACCENT)
    frame = textbox(slide, int(x), Inches(2.3), cx, Inches(1.2))
    write(frame, s["stat"], size=80, colour=WHITE, bold=True, align=PP_ALIGN.CENTER,
          first=True, space_after=0)
    frame = textbox(slide, int(x + Inches(0.3)), Inches(3.62), int(cx - Inches(0.6)),
                    Inches(0.8))
    write(frame, s["stat_label"], size=14, colour=RGBColor(0xF3, 0xD5, 0xD5),
          align=PP_ALIGN.CENTER, first=True, space_after=0, line_spacing=1.2)

    frame = textbox(slide, MARGIN, Inches(5.7), BODY_W, Inches(0.5))
    write(frame, s["detail"], size=16, colour=MUTED, first=True, space_after=0)
    rect(slide, MARGIN, Inches(6.35), BODY_W, Pt(1), fill=LINE)
    frame = textbox(slide, MARGIN, Inches(6.55), BODY_W, Inches(0.5))
    write(frame, "Déplacées, non écartées : aucune alerte n'a été retirée du rapport.",
          size=16, colour=WARM, bold=True, first=True, space_after=0)
    return slide


def page_closing(prs, s, **kw):
    slide = blank(prs)
    titre(slide, s["title"], **kw)
    frame = textbox(slide, MARGIN, Inches(1.95), BODY_W, Inches(1.6))
    for index, item in enumerate(s["bullets"]):
        write(frame, "•  " + item, size=18, first=(index == 0), space_after=16,
              line_spacing=1.2)
    rect(slide, MARGIN, Inches(3.9), BODY_W, Inches(1.9), fill=PALE)
    rect(slide, MARGIN, Inches(3.9), Pt(4), Inches(1.9), fill=ACCENT)
    frame = textbox(slide, MARGIN + Inches(0.45), Inches(4.25),
                    BODY_W - Inches(0.9), Inches(1.4))
    write(frame, s["punch"], size=20, colour=INK, bold=True, first=True,
          space_after=0, line_spacing=1.3)
    return slide


def page_end(prs, s, **_):
    slide = blank(prs)
    rect(slide, 0, 0, W, H, fill=ACCENT)
    frame = textbox(slide, MARGIN, Inches(2.6), BODY_W, Inches(1.4))
    write(frame, s["title"], size=62, colour=WHITE, bold=True,
          align=PP_ALIGN.CENTER, first=True, space_after=10)
    write(frame, s["subtitle"], size=26, colour=RGBColor(0xF3, 0xD5, 0xD5),
          align=PP_ALIGN.CENTER)
    frame = textbox(slide, MARGIN, H - Inches(1.3), BODY_W, Inches(0.5))
    write(frame, s["meta"], size=13, colour=RGBColor(0xE0, 0xB4, 0xB4),
          align=PP_ALIGN.CENTER, first=True, space_after=0)
    return slide


def page_section(prs, s, **_):
    slide = blank(prs)
    rect(slide, 0, Inches(2.8), W, Inches(1.9), fill=PALE)
    frame = textbox(slide, MARGIN, Inches(3.1), BODY_W, Inches(1.3))
    write(frame, s["title"], size=46, colour=ACCENT, bold=True, first=True,
          space_after=6)
    write(frame, s["subtitle"], size=19, colour=MUTED)
    return slide


LAYOUTS = {
    "title": page_title, "agenda": page_agenda, "stat": page_stat,
    "quote": page_quote, "table": page_table, "figure": page_figure,
    "bullets": page_bullets, "demo": page_demo, "result": page_result,
    "closing": page_closing, "end": page_end, "section": page_section,
}


# ------------------------------------------------------------------ montage
def build(destination: Path) -> tuple[Path, float, int]:
    data = gather()
    pages = slides(data)

    prs = Presentation()
    prs.slide_width, prs.slide_height = W, H

    principales = [s for s in pages if s.get("minutes") is not None]
    total_minutes = sum(s.get("minutes", 0) for s in pages)

    numerotees = [s for s in pages if s["kind"] not in ("title", "end", "section")
                  and not s["title"].startswith("Annexe")]
    total_numero = len(numerotees)

    numero = 0
    for s in pages:
        if s in numerotees:
            numero += 1
            kw = {"numero": numero, "total": total_numero}
        else:
            kw = {}
        slide = LAYOUTS[s["kind"]](prs, s, **kw)
        if s.get("notes"):
            minutes = s.get("minutes")
            entete = (f"[{minutes:g} min]\n\n" if minutes else "")
            notes(slide, entete + s["notes"])

    destination.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(destination))
    return destination, total_minutes, len(pages)


def main() -> int:
    destination, minutes, nombre = build(ROOT / "PRESENTATION.pptx")
    print(f"Presentation ecrite : {destination}")
    print(f"{nombre} diapositives  ·  {minutes:.2f} min de contenu minute")
    if minutes > 20.5:
        print(f"ATTENTION : {minutes:.1f} min depasse les 20 min visees.")
    elif minutes < 18:
        print(f"ATTENTION : {minutes:.1f} min, c'est court pour 20 min.")
    else:
        print("Duree conforme a la cible de 20 minutes.")
    print("Les notes de l'orateur sont dans le fichier : affichage Presentateur.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
