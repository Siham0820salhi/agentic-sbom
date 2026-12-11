"""La porte unique d'exécution d'un outil externe.

C'est, avec `worker/service.py`, l'un des deux seuls fichiers autorisés à lancer un
processus. Les tests portent donc d'abord sur ce qui doit être **refusé**, et seulement
ensuite sur ce qui doit fonctionner.

Le test marqué `live` lance le vrai Syft. Il s'ignore si l'outil est absent, avec son
motif : une machine sans Syft est une situation normale, pas un échec.
"""
import subprocess

import pytest

from agenticsbom.tools import runner


class FakeCompleted:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def fake_run(result=None, exc=None, log=None):
    def run(command, **kwargs):
        if log is not None:
            log.append((command, kwargs))
        if exc is not None:
            raise exc
        return result or FakeCompleted()
    return run


@pytest.fixture
def syft_present(monkeypatch):
    monkeypatch.setattr(runner.shutil, "which",
                        lambda name: f"C:/outils/{name}.exe" if name in runner.ALLOWED
                        else None)


# ------------------------------------------------------- la liste blanche

@pytest.mark.parametrize("outil", ["syft", "grype"])
def test_les_outils_prevus_sont_autorises(outil):
    assert outil in runner.ALLOWED


@pytest.mark.parametrize("outil", ["curl", "python", "cmd", "powershell", "pip",
                                   "bash", "", "sYfT"])
def test_tout_autre_executable_est_refuse(outil):
    """Un nom d'outil venu d'ailleurs ne doit jamais devenir une commande."""
    with pytest.raises(runner.ToolRefused, match="outil non autorisé"):
        runner.run(outil, ["--version"])


def test_un_outil_refuse_ne_regarde_meme_pas_le_disque(monkeypatch):
    appels = []
    monkeypatch.setattr(runner.shutil, "which", lambda n: appels.append(n))
    with pytest.raises(runner.ToolRefused):
        runner.run("curl", [])
    assert appels == [], "le refus doit précéder toute recherche"


def test_available_ne_resout_que_les_outils_autorises(syft_present):
    assert runner.available("syft") is not None
    assert runner.available("curl") is None


# ------------------------------------------------------------ les arguments

@pytest.mark.parametrize("argument", [
    "scan; whoami", "dir | more", "a && b", "$(id)", "`id`", "x\ny", "a > fichier",
    "a\x00b", "<(cmd)", "%PATH%",
])
def test_un_argument_de_forme_inattendue_est_refuse(argument):
    with pytest.raises(runner.ToolRefused, match="argument refusé"):
        runner.check_arguments([argument])


@pytest.mark.parametrize("argument", [
    "scan", "-o", "--quiet", "cyclonedx-json", "dir:C:/projets/mon-projet",
    "C:\\Users\\REDIA\\projet", "pkg:pypi/requests@2.19.0", "--max=10",
])
def test_les_arguments_legitimes_passent(argument):
    runner.check_arguments([argument])


def test_un_argument_non_textuel_est_refuse():
    with pytest.raises(runner.ToolRefused, match="non textuel"):
        runner.check_arguments([42])


def test_un_argument_demesure_est_refuse():
    with pytest.raises(runner.ToolRefused):
        runner.check_arguments(["a" * 5000])


def test_le_refus_a_lieu_avant_le_lancement(syft_present):
    log = []
    with pytest.raises(runner.ToolRefused):
        runner.run("syft", ["scan; rm -rf /"], runner=fake_run(log=log))
    assert log == []


# ------------------------------------------------------------- la commande

def test_la_commande_est_une_liste(syft_present):
    log = []
    runner.run("syft", ["version"], runner=fake_run(log=log))
    command, _ = log[0]
    assert isinstance(command, list) and command[1] == "version"


def test_le_chemin_vient_du_systeme_jamais_de_l_appelant(syft_present):
    """L'exécutable est résolu ici ; l'appelant ne fournit que des arguments."""
    log = []
    runner.run("syft", ["version"], runner=fake_run(log=log))
    assert log[0][0][0] == "C:/outils/syft.exe"


def test_aucun_interpreteur_de_commandes(syft_present):
    log = []
    runner.run("syft", ["version"], runner=fake_run(log=log))
    assert log[0][1]["shell"] is False


def test_un_delai_est_toujours_transmis(syft_present):
    log = []
    runner.run("syft", ["version"], runner=fake_run(log=log))
    assert log[0][1]["timeout"] == runner.DEFAULT_TIMEOUT_S


# --------------------------------------------------------- l'environnement

def test_l_environnement_du_fils_est_restreint(monkeypatch):
    """Le processus fils n'a aucune raison de voir une clé d'API."""
    monkeypatch.setenv("AGENTICSBOM_NVD_API_KEY", "clef-tres-secrete")
    monkeypatch.setenv("PATH", "C:/windows")
    environnement = runner.clean_environment()
    assert "AGENTICSBOM_NVD_API_KEY" not in environnement
    assert environnement["PATH"] == "C:/windows"


def test_seules_les_variables_prevues_sont_transmises(monkeypatch):
    monkeypatch.setenv("UNE_VARIABLE_A_NOUS", "x")
    assert set(runner.clean_environment()) <= set(runner.PASSTHROUGH)


def test_l_environnement_restreint_est_bien_passe_au_processus(syft_present, monkeypatch):
    monkeypatch.setenv("AGENTICSBOM_NVD_API_KEY", "clef")
    log = []
    runner.run("syft", ["version"], runner=fake_run(log=log))
    assert "AGENTICSBOM_NVD_API_KEY" not in log[0][1]["env"]


# ------------------------------------------------------------- les échecs

def test_un_outil_absent_est_un_resultat_pas_une_exception(monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda name: None)
    outcome = runner.run("syft", ["version"])
    assert not outcome.ok and "n'est pas installé" in outcome.error


def test_un_depassement_de_delai_est_rapporte(syft_present):
    outcome = runner.run("syft", ["version"],
                         runner=fake_run(exc=subprocess.TimeoutExpired("x", 1)))
    assert not outcome.ok and "dépassé le délai" in outcome.error


def test_une_erreur_systeme_est_rapportee(syft_present):
    outcome = runner.run("syft", ["version"], runner=fake_run(exc=OSError("accès refusé")))
    assert not outcome.ok and "n'a pas pu être lancé" in outcome.error


def test_un_code_de_retour_non_nul_n_est_pas_ok(syft_present):
    outcome = runner.run("syft", ["version"],
                         runner=fake_run(FakeCompleted(returncode=2, stderr="boum")))
    assert not outcome.ok and outcome.returncode == 2 and "boum" in outcome.stderr


def test_une_sortie_demesuree_est_tronquee_et_signalee(syft_present):
    enorme = "x" * (runner.MAX_OUTPUT_BYTES + 1000)
    outcome = runner.run("syft", ["version"], runner=fake_run(FakeCompleted(stdout=enorme)))
    assert outcome.truncated
    assert len(outcome.stdout) <= runner.MAX_OUTPUT_BYTES


def test_la_sortie_d_erreur_est_bornee(syft_present):
    outcome = runner.run("syft", ["version"],
                         runner=fake_run(FakeCompleted(returncode=1, stderr="e" * 10000)))
    assert len(outcome.stderr) <= 4000


# ------------------------------------------------------------- la version

def test_la_version_est_extraite_de_la_sortie(syft_present, monkeypatch):
    """Enregistrer la version n'est pas cosmétique : deux versions de Syft
    n'inventorient pas forcément à l'identique."""
    sortie = "Application:   syft\nVersion:       1.57.2\nBuildDate:     2026\n"
    monkeypatch.setattr(runner, "run",
                        lambda *a, **k: runner.ToolOutcome(tool="syft", returncode=0,
                                                           stdout=sortie))
    assert runner.version("syft") == "1.57.2"


def test_une_sortie_sans_ligne_version_rend_la_premiere_ligne(syft_present, monkeypatch):
    monkeypatch.setattr(runner, "run",
                        lambda *a, **k: runner.ToolOutcome(tool="syft", returncode=0,
                                                           stdout="syft 1.57.2\nautre"))
    assert runner.version("syft") == "syft 1.57.2"


def test_une_sortie_vide_vaut_none(syft_present, monkeypatch):
    monkeypatch.setattr(runner, "run",
                        lambda *a, **k: runner.ToolOutcome(tool="syft", returncode=0,
                                                           stdout="   "))
    assert runner.version("syft") is None


def test_une_version_indisponible_vaut_none(monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda name: None)
    assert runner.version("syft") is None


# --------------------------------------------------------------- avec Syft

@pytest.mark.live
def test_syft_reel_repond(tmp_path):
    """Lance le vrai Syft. S'ignore si l'outil n'est pas installé."""
    if runner.available("syft") is None:
        pytest.skip("syft n'est pas installé sur ce poste")
    outcome = runner.run("syft", ["version"])
    assert outcome.ok and outcome.stdout.strip()
