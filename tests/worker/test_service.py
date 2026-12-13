"""Le lancement d'un scan depuis le tableau de bord (décision 005).

Le service est le seul pont entre l'interface et l'exécution. Deux propriétés comptent
plus que les autres et sont testées en premier : la commande est construite en **liste**
(jamais interprétée par un interpréteur de commandes), et un échec du scan est une
**valeur de retour**, jamais une exception qui emporterait l'interface.
"""
import subprocess
import sys
from pathlib import Path

import pytest

from agenticsbom.worker import service


class FakeCompleted:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def fake_runner(result=None, exc=None, log=None):
    def run(command, **kwargs):
        if log is not None:
            log.append((command, kwargs))
        if exc is not None:
            raise exc
        return result or FakeCompleted()
    return run


def artefacts(root: Path, scan_id: str, *names: str) -> Path:
    directory = root / scan_id
    directory.mkdir(parents=True, exist_ok=True)
    for name in names:
        (directory / name).write_text("{}", encoding="utf-8")
    return directory


# --------------------------------------------------- l'identifiant de scan

@pytest.mark.parametrize("scan_id", ["demo", "scan-2026_01", "a.b", "x" * 64])
def test_identifiant_accepte(scan_id):
    assert service.is_valid_scan_id(scan_id)


@pytest.mark.parametrize("scan_id, pourquoi", [
    ("", "vide"),
    ("..", "remonte d'un dossier"),
    (".", "dossier courant"),
    ("a/b", "séparateur POSIX"),
    ("a\\b", "séparateur Windows"),
    ("../etc", "traversée de chemin"),
    ("a b", "espace"),
    ("x" * 65, "trop long"),
    ("scan;rm -rf /", "tentative d'injection"),
    ("C:demo", "préfixe de lecteur"),
])
def test_identifiant_refuse(scan_id, pourquoi):
    """Un identifiant devient un nom de dossier : il doit rester inoffensif."""
    assert not service.is_valid_scan_id(scan_id), pourquoi


def test_un_identifiant_invalide_leve_avant_tout_lancement():
    with pytest.raises(ValueError, match="identifiant de scan invalide"):
        service.build_command("C:/projets/demo", "../evasion")


# ------------------------------------------------------------- la commande

def test_la_commande_est_une_liste_d_arguments():
    """Une chaîne serait interprétée par l'interpréteur de commandes."""
    command = service.build_command("C:/projets/demo", "demo")
    assert isinstance(command, list)
    assert all(isinstance(part, str) for part in command)


def test_la_commande_utilise_l_interpreteur_courant():
    """Sinon le scan tournerait hors de l'environnement virtuel du projet."""
    assert service.build_command("C:/p", "demo")[0] == sys.executable


def test_la_commande_appelle_le_module_du_projet():
    command = service.build_command("C:/p", "demo")
    assert command[1:4] == ["-m", "agenticsbom.cli", "scan"]


def test_le_chemin_est_un_argument_separe():
    """Un chemin contenant un espace ne doit pas se scinder en deux arguments."""
    command = service.build_command("C:/mes projets/demo", "demo")
    assert "C:/mes projets/demo" in command


def test_un_point_virgule_dans_le_chemin_reste_un_argument():
    command = service.build_command("C:/p; shutdown /s", "demo")
    assert "C:/p; shutdown /s" in command
    assert not any(part == "shutdown" for part in command)


def test_nvd_desactive_par_defaut():
    """L'enrichissement NVD est lent et limité en débit : il doit être explicite."""
    assert "--nvd" not in service.build_command("C:/p", "demo")


def test_nvd_active_passe_son_plafond():
    command = service.build_command("C:/p", "demo", use_nvd=True, nvd_max=5)
    assert command[command.index("--nvd-max") + 1] == "5"


def test_le_plafond_nvd_est_converti_en_entier():
    """Une valeur venue d'un champ de formulaire ne doit pas atteindre la commande brute."""
    command = service.build_command("C:/p", "demo", use_nvd=True, nvd_max="7")
    assert command[command.index("--nvd-max") + 1] == "7"


# ---------------------------------------------------------- les artefacts

def test_artefacts_absents_valent_none(tmp_path):
    assert set(service.ScanService(tmp_path).artifacts("inexistant").values()) == {None}


def test_artefacts_presents_sont_retournes(tmp_path):
    artefacts(tmp_path, "demo", "scan.json", "rapport.pdf")
    found = service.ScanService(tmp_path).artifacts("demo")
    assert found["scan_json"] is not None and found["report_pdf"] is not None
    assert found["report_html"] is None and found["sbom_json"] is None
    artefacts(tmp_path, "demo", "grype-results.json")
    found = service.ScanService(tmp_path).artifacts("demo")
    assert found["grype_json"] is not None


def test_un_dossier_portant_le_nom_d_un_artefact_n_est_pas_un_artefact(tmp_path):
    (tmp_path / "demo" / "scan.json").mkdir(parents=True)
    assert service.ScanService(tmp_path).artifacts("demo")["scan_json"] is None


# ------------------------------------------------------------ le lancement

def test_un_scan_reussi_expose_ses_fichiers(tmp_path):
    artefacts(tmp_path, "demo", "scan.json", "rapport.pdf", "rapport.html")
    outcome = service.ScanService(tmp_path, runner=fake_runner()).start("C:/p", "demo")
    assert outcome.ok and outcome.report_pdf.name == "rapport.pdf"


def test_un_code_de_retour_nul_sans_resultat_n_est_pas_un_succes(tmp_path):
    """Le scan a pu s'arrêter proprement sans rien produire."""
    outcome = service.ScanService(tmp_path, runner=fake_runner()).start("C:/p", "demo")
    assert not outcome.ok


def test_un_echec_du_scan_ne_leve_pas(tmp_path):
    runner = fake_runner(FakeCompleted(returncode=2, stderr="chemin introuvable"))
    outcome = service.ScanService(tmp_path, runner=runner).start("C:/p", "demo")
    assert outcome.returncode == 2 and "chemin introuvable" in outcome.output


def test_la_sortie_standard_et_la_sortie_d_erreur_sont_conservees(tmp_path):
    runner = fake_runner(FakeCompleted(stdout="progression", stderr="avertissement"))
    outcome = service.ScanService(tmp_path, runner=runner).start("C:/p", "demo")
    assert "progression" in outcome.output and "avertissement" in outcome.output


def test_un_depassement_de_delai_est_rapporte_sans_exception(tmp_path):
    runner = fake_runner(exc=subprocess.TimeoutExpired(cmd="x", timeout=1))
    outcome = service.ScanService(tmp_path, runner=runner).start(
        "C:/p", "demo", timeout_s=1)
    assert not outcome.ok and "dépassé le délai" in outcome.output


def test_un_interpreteur_introuvable_est_rapporte_sans_exception(tmp_path):
    runner = fake_runner(exc=OSError("python introuvable"))
    outcome = service.ScanService(tmp_path, runner=runner).start("C:/p", "demo")
    assert not outcome.ok and "n'a pas pu être lancé" in outcome.output


def test_la_sortie_est_capturee_et_non_affichee(tmp_path):
    """Streamlit ne doit pas recevoir la sortie du scan sur sa propre console."""
    log = []
    service.ScanService(tmp_path, runner=fake_runner(log=log)).start("C:/p", "demo")
    _, kwargs = log[0]
    assert kwargs["capture_output"] is True and kwargs["text"] is True


def test_un_delai_est_toujours_transmis(tmp_path):
    """Sans délai, un scan bloqué figerait l'interface indéfiniment."""
    log = []
    service.ScanService(tmp_path, runner=fake_runner(log=log)).start("C:/p", "demo")
    assert log[0][1]["timeout"] == service.DEFAULT_TIMEOUT_S


def test_la_duree_est_mesuree(tmp_path):
    outcome = service.ScanService(tmp_path, runner=fake_runner()).start("C:/p", "demo")
    assert outcome.duration_s >= 0


# -------------------------------------------------------- les scans connus

def test_aucun_scan_connu_quand_le_dossier_n_existe_pas(tmp_path):
    assert service.ScanService(tmp_path / "absent").known_scans() == []


def test_seuls_les_scans_aboutis_sont_listes(tmp_path):
    artefacts(tmp_path, "termine", "scan.json")
    artefacts(tmp_path, "interrompu")
    assert service.ScanService(tmp_path).known_scans() == ["termine"]


def test_les_scans_sont_listes_dans_un_ordre_stable(tmp_path):
    for name in ("charlie", "alpha", "bravo"):
        artefacts(tmp_path, name, "scan.json")
    assert service.ScanService(tmp_path).known_scans() == ["alpha", "bravo", "charlie"]
