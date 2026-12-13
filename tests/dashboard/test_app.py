"""Le tableau de bord exécuté pour de vrai, page par page.

Les tests précédents portent sur des fonctions pures. Ceux-ci lancent l'application avec
le banc d'essai de Streamlit : c'est le seul moyen d'attraper les pannes qui ne vivent
que dans le rendu — un argument de widget retiré par une mise à jour, une page qui
tombe sur un scan vide, un formulaire qui laisse passer un nom de dossier dangereux.

Rappel du motif : le tableau de bord a déjà planté en production sur un scan hors ligne,
dont la répartition des priorités est vide.
"""
import json
import shutil
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parents[2] / "dashboard" / "app.py")
PAGES = [
    "Vue d'ensemble",
    "SBOM",
    "Vulnérabilités",
    "Comparaison Grype",
    "Atteignabilité",
    "Remédiation",
    "Traçabilité",
]
SCAN = "Analyser un projet"


def report(**over):
    """Un scan minimal, de la forme écrite par `agenticsbom scan`."""
    base = {
        "scan_id": "essai", "target": "C:/projets/demo", "status": "COMPLETED",
        "tool_version": "0.1.0",
        "coverage": {"sources_queried": ["OSV"], "sources_not_implemented": ["GHSA"],
                     "reachability_level": "PACKAGE_LEVEL", "llm_used": False,
                     "notes": []},
        "sbom": {"quality": {"status": "COMPLETE", "n_components": 1, "n_direct": 1,
                             "n_transitive": 0, "n_exact_versions": 1,
                             "n_unknown_versions": 0,
                             "justification": "Verrouillage complet.",
                             "limitations": []},
                 "components": [{"name": "requests", "version": "2.31.0",
                                 "dependency_type": "DIRECT", "depth": 1,
                                 "purl": "pkg:pypi/requests@2.31.0"}],
                 "edges": []},
        "vulnerabilities": [], "findings": {}, "remediation": {},
        "metrics": {"components": 1, "direct": 1, "transitive": 0,
                    "alerts_by_presence": 0, "alerts_after_reachability": 0,
                    "reachability": {}, "severity": {}, "priority": {},
                    "quick_wins": []},
        "errors": [], "counters": {},
    }
    base.update(over)
    return base


@pytest.fixture
def scans(tmp_path):
    """Un dossier de scans contenant une analyse exploitable."""
    directory = tmp_path / "essai"
    directory.mkdir()
    (directory / "scan.json").write_text(json.dumps(report()), encoding="utf-8")
    return tmp_path


def app(scans_directory=None, page=None):
    at = AppTest.from_file(APP, default_timeout=90).run()
    if scans_directory is not None:
        at.sidebar.text_input[0].set_value(str(scans_directory)).run()
    if page is not None:
        at.sidebar.radio[0].set_value(page).run()
    return at


def erreurs(at):
    return [str(e.value) for e in at.exception]


# ---------------------------------------------------------------- démarrage

def test_l_application_demarre(scans):
    at = app(scans)
    assert not erreurs(at) and at.title[0].value == "AgenticSBOM"


@pytest.mark.parametrize("page", PAGES)
def test_chaque_page_s_affiche(scans, page):
    assert not erreurs(app(scans, page))


def test_analyser_est_la_premiere_entree(scans):
    """Sur un poste neuf, il n'y a rien à lire : il faut pouvoir lancer une analyse."""
    assert app(scans).sidebar.radio[0].options[0] == SCAN


def test_un_dossier_vide_n_est_pas_une_impasse(tmp_path):
    """Aucun scan : l'interface doit dire quoi faire, pas rester muette."""
    at = app(tmp_path)
    assert not erreurs(at)
    assert at.sidebar.radio[0].value == SCAN


def test_un_scan_sans_vulnerabilite_ne_fait_pas_planter_les_graphiques(scans):
    """Le cas exact qui plantait : aucune priorité, donc aucune série à colorer."""
    at = app(scans, "Vue d'ensemble")
    assert not erreurs(at)
    assert any("pas de statut à répartir" in c.value for c in at.caption)


def test_un_fichier_illisible_est_signale(tmp_path):
    (tmp_path / "casse").mkdir()
    (tmp_path / "casse" / "scan.json").write_text("{ceci n'est pas du json",
                                                  encoding="utf-8")
    at = app(tmp_path)
    assert not erreurs(at)


# ------------------------------------------------------------- les bandeaux

def test_une_couverture_partielle_est_annoncee(tmp_path):
    directory = tmp_path / "partiel"
    directory.mkdir()
    (directory / "scan.json").write_text(
        json.dumps(report(status="COMPLETED_PARTIAL")), encoding="utf-8")
    at = app(tmp_path, "Vue d'ensemble")
    assert any("couverture est partielle" in w.value for w in at.warning)


def test_un_arret_pour_donnees_insuffisantes_est_une_erreur_visible(tmp_path):
    directory = tmp_path / "vide"
    directory.mkdir()
    (directory / "scan.json").write_text(
        json.dumps(report(status="STOPPED_INSUFFICIENT_DATA")), encoding="utf-8")
    at = app(tmp_path, "Vue d'ensemble")
    assert at.error


def test_les_mentions_d_honnetete_sont_sur_la_page_d_accueil(scans):
    at = app(scans, "Vue d'ensemble")
    textes = " ".join(c.value for c in at.caption)
    assert "n'est pas écarter" in textes


@pytest.mark.parametrize("mention", [
    "Aucun modèle de langage",
    "Atteignabilité niveau paquet",
    "Source : OSV.dev",
    "Commandes proposées, jamais exécutées",
])
def test_les_limites_sont_annoncees_des_l_en_tete(scans, mention):
    """Ce que l'outil ne fait pas doit se lire avant les chiffres, pas après."""
    assert any(mention in m.value for m in app(scans).markdown)


# ---------------------------------------------------------- téléchargements

def test_les_donnees_brutes_sont_telechargeables(scans):
    labels = [b.label for b in app(scans, "Vue d'ensemble").sidebar.get("download_button")]
    assert "Données brutes" in labels


def test_un_pdf_absent_est_proposé_a_la_generation(scans):
    """Les scans produits avant le PDF ne doivent pas rester sans rapport."""
    at = app(scans, "Vue d'ensemble")
    assert any("Générer le rapport PDF" in b.label for b in at.sidebar.button)


def test_un_pdf_present_est_propose_au_telechargement(scans):
    (scans / "essai" / "rapport.pdf").write_bytes(b"%PDF-1.4\n")
    labels = [b.label for b in app(scans, "SBOM").sidebar.get("download_button")]
    assert "Rapport PDF" in labels
    assert not any("Générer" in b.label for b in app(scans, "SBOM").sidebar.button)


# --------------------------------------------------- le formulaire d'analyse

def soumettre(at, chemin, nom):
    at.text_input[0].set_value(chemin)
    at.text_input[1].set_value(nom)
    at.button[0].click().run()
    return [str(e.value) for e in at.error]


def test_la_commande_equivalente_est_montree(scans):
    """L'utilisateur doit pouvoir rejouer l'analyse hors de l'interface."""
    at = app(scans, SCAN)
    assert any("agenticsbom scan" in c.value for c in at.code)


def test_un_chemin_vide_est_refuse(scans):
    assert any("Indiquez d'abord le dossier" in m
               for m in soumettre(app(scans, SCAN), "", "demo"))


def test_un_nom_d_analyse_avec_traversee_est_refuse(scans):
    """Ce nom devient un dossier : `..` écrirait hors du dossier de résultats."""
    messages = soumettre(app(scans, SCAN), str(scans), "../evasion")
    assert any("Nom d'analyse refusé" in m for m in messages)


@pytest.mark.parametrize("nom", ["a/b", "a\\b", "scan;rm -rf /", "x" * 65])
def test_les_noms_dangereux_sont_refuses(scans, nom):
    assert any("Nom d'analyse refusé" in m for m in soumettre(app(scans, SCAN),
                                                              str(scans), nom))


def test_un_dossier_de_projet_introuvable_est_refuse(scans):
    messages = soumettre(app(scans, SCAN), str(scans / "nulle-part"), "demo")
    assert any("introuvable" in m for m in messages)


def test_le_refus_a_lieu_avant_tout_lancement(scans, monkeypatch):
    """Aucun sous-processus ne doit démarrer sur une saisie refusée."""
    at = app(scans, SCAN)
    messages = soumettre(at, str(scans), "../evasion")
    assert messages and not at.status


# ---------------------------------------------------------- comparaison Grype

def test_grype_non_execute_est_signale(scans):
    at = app(scans, "Comparaison Grype")

    assert not erreurs(at)
    assert any("Grype n'a pas été exécuté" in m.value for m in at.info)


def test_grype_indisponible_est_signale(scans):
    document = report(
        grype={
            "queried": True,
            "available": False,
            "error": "Grype introuvable",
        }
    )
    (scans / "essai" / "scan.json").write_text(
        json.dumps(document), encoding="utf-8"
    )

    at = app(scans, "Comparaison Grype")

    assert not erreurs(at)
    assert any("Grype n'est pas disponible" in w.value for w in at.warning)


def test_grype_sans_vulnerabilite_est_affiche(scans):
    document = report(
        grype={"queried": True, "available": True, "tool_version": "0.122.1",
               "duration_s": 1.2},
        grype_results=[],
    )
    (scans / "essai" / "scan.json").write_text(
        json.dumps(document), encoding="utf-8"
    )

    at = app(scans, "Comparaison Grype")

    assert not erreurs(at)
    assert any(
        "Grype n'a détecté aucune vulnérabilité" in m.value
        for m in at.success
    )


def test_grype_affiche_les_vulnerabilites_et_les_corrections(scans):
    matches = [
        {
            "vuln_id": "CVE-2025-1234",
            "package": "requests",
            "version": "2.31.0",
            "severity": "High",
            "fixed_versions": ["2.32.0"],
            "data_source": "NVD",
        },
        {
            "vuln_id": "CVE-2025-5678",
            "package": "urllib3",
            "version": "1.26.0",
            "severity": "Critical",
            "fixed_versions": ["1.26.5"],
            "data_source": "GitHub Advisory",
        },
    ]

    document = report(
        grype={"queried": True, "available": True, "tool_version": "0.122.1",
               "duration_s": 2.5},
        grype_results=matches,
    )
    (scans / "essai" / "scan.json").write_text(
    json.dumps(document), encoding="utf-8"
    )

    (scans / "essai" / "grype-results.json").write_text(
    json.dumps(matches), encoding="utf-8"
    )

    at = app(scans, "Comparaison Grype")

    assert not erreurs(at)
    assert len(at.dataframe) == 1

    displayed = at.dataframe[0].value
    assert "CVE-2025-1234" in displayed["Identifiant"].tolist()
    assert "CVE-2025-5678" in displayed["Identifiant"].tolist()
    assert "2.32.0" in displayed["Versions corrigées"].tolist()
    assert "1.26.5" in displayed["Versions corrigées"].tolist()
