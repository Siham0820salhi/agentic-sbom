"""Apparence du tableau de bord : thème sombre et couleurs des graphiques.

Le choix d'un thème n'est pas qu'esthétique ici. Le vocabulaire du projet (étape 8 §2)
interdit le vert dans tout ce qui se lit comme un verdict de sécurité : le vert dit
« sans danger », et l'analyse ne produit jamais cette conclusion. La palette est donc
une règle, et elle se teste.
"""
import tomllib
from pathlib import Path

import pytest

from agenticsbom.dashboard.main import ARTIFACTS, PALETTES, palette

CONFIG = Path(__file__).resolve().parents[2] / ".streamlit" / "config.toml"

#: Teintes franchement vertes, celles qui se lisent « tout va bien ».
VERTS = {"green", "#00ff00", "#22c55e", "#16a34a", "#4ade80", "#10b981", "#34d399"}


@pytest.fixture(scope="module")
def config():
    return tomllib.loads(CONFIG.read_text(encoding="utf-8"))


# ------------------------------------------------------------------ palette

def test_les_deux_themes_sont_definis():
    assert set(PALETTES) == {"dark", "light"}


def test_chaque_theme_fournit_les_memes_roles():
    assert PALETTES["dark"].keys() == PALETTES["light"].keys() == {"accent", "warn"}


def test_aucune_teinte_verte_dans_les_graphiques():
    """Une barre verte ferait lire « sans danger » là où rien ne l'autorise."""
    for colours in PALETTES.values():
        for value in colours.values():
            assert value.lower() not in VERTS


def test_hors_execution_streamlit_le_theme_sombre_fait_foi():
    """Le tableau de bord doit rester lisible même sans contexte de thème."""
    assert palette() == PALETTES["dark"]


# ----------------------------------------------------- le fichier de thème

def test_le_mode_sombre_est_le_defaut(config):
    assert config["theme"]["base"] == "dark"


def test_le_theme_clair_reste_disponible(config):
    """Définir les deux permet la bascule par le menu, sans relancer l'application."""
    assert "dark" in config["theme"] and "light" in config["theme"]


@pytest.mark.parametrize("variante", ["dark", "light"])
@pytest.mark.parametrize("clef", ["primaryColor", "backgroundColor", "textColor"])
def test_chaque_variante_definit_ses_couleurs_essentielles(config, variante, clef):
    assert config["theme"][variante][clef].startswith("#")


def test_aucune_couleur_verte_dans_les_series_du_theme(config):
    for colour in config["theme"]["chartCategoricalColors"]:
        assert colour.lower() not in VERTS


def test_aucune_police_distante(config):
    """Charger une police en ligne ferait sortir une requête du poste pendant l'analyse."""
    assert "fontFaces" not in config["theme"]
    for clef in ("font", "headingFont", "codeFont"):
        assert config["theme"][clef] in ("sans-serif", "serif", "monospace")


def test_aucune_statistique_d_usage_n_est_envoyee(config):
    assert config["browser"]["gatherUsageStats"] is False


# -------------------------------------------------------- téléchargements

def test_le_rapport_pdf_est_propose_en_premier():
    """C'est le document que l'on montre ; il doit être le plus accessible."""
    assert ARTIFACTS[0][0] == "report_pdf"


def test_chaque_artefact_declare_son_type():
    for key, label, filename, mime in ARTIFACTS:
        assert key and label and filename and "/" in mime


def test_le_pdf_est_annonce_comme_un_pdf():
    """Un type erroné ferait ouvrir le fichier dans le mauvais logiciel."""
    assert dict((a[0], a[3]) for a in ARTIFACTS)["report_pdf"] == "application/pdf"
