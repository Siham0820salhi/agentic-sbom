"""Le constructeur unique de paragraphes PDF (étape 9).

Ces tests valent surtout par ce qu'ils interdisent : un texte d'avis venu d'OSV est une
chaîne contrôlée par un tiers, et ReportLab interprète des balises. Chacun des cas
ci-dessous correspond à un comportement observé pendant la conception.
"""
import pytest
from reportlab.lib.styles import getSampleStyleSheet

from agenticsbom.reporting import primitives


@pytest.fixture
def style():
    return getSampleStyleSheet()["Normal"]


# --------------------------------------------------------------- safe_text

@pytest.mark.parametrize("payload, forbidden", [
    ('<img src="C:/Windows/win.ini"/>', "<img"),
    ('<a href="http://exfiltration.example">clic</a>', "<a "),
    ('<font size="40" color="red">SAFE</font>', "<font"),
    ("<b>gras", "<b>"),
])
def test_balise_neutralisee(payload, forbidden):
    """Image locale, lien sortant, usurpation visuelle, balise non fermée."""
    rendered = primitives.safe_text(payload)
    assert forbidden not in rendered
    assert "&lt;" in rendered


def test_esperluette_echappee_avant_les_chevrons():
    """Sinon `&lt;` deviendrait `&amp;lt;` et la balise réapparaîtrait."""
    assert primitives.safe_text("a & <b>") == "a &amp; &lt;b&gt;"


def test_caractere_invisible_retire():
    """Une marque bidi dans un nom de paquet peut inverser l'affichage."""
    assert "\u202e" not in primitives.safe_text("requests\u202egnp.exe")


def test_troncature_a_la_limite():
    assert len(primitives.safe_text("x" * 500, limit=80)) <= 80


def test_valeur_absente_devient_chaine_vide():
    assert primitives.safe_text(None) == ""


def test_valeur_non_textuelle_acceptee():
    assert primitives.safe_text(42) == "42"


# ------------------------------------------------------------------- para

def test_para_n_interprete_rien(style):
    """Le texte reste du texte, quelle que soit son origine."""
    paragraph = primitives.para("<b>CVE-2024-0001</b>", style)
    assert paragraph.getPlainText() == "<b>CVE-2024-0001</b>"


def test_para_accepte_une_valeur_quelconque(style):
    assert primitives.para(3.5, style).getPlainText() == "3.5"


def test_rich_interprete_le_balisage_du_code(style):
    """`rich` est le seul à interpréter : il est réservé au balisage écrit en dur."""
    assert primitives.rich("<b>Total</b>", style).getPlainText() == "Total"


# --------------------------------------------------------------- la règle

def test_primitives_est_le_seul_constructeur():
    """Garde-fou lisible ici même ; la règle complète est dans tests/architecture."""
    source = (primitives.__file__)
    with open(source, encoding="utf-8") as handle:
        text = handle.read()
    assert text.count("Paragraph(") == 2, "para() et rich(), et rien d'autre"
