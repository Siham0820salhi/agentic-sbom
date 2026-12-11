"""Grype comme troisième source et comme référence externe.

Les propriétés qui comptent ici sont celles que la consigne impose : **aucun avis n'est
supprimé d'aucun côté**, **aucun dédoublonnage sans identité démontrée**, et Grype
**n'est jamais simulé**.

Le test marqué `live` lance le vrai Grype sur un SBOM du dépôt et s'ignore s'il est
absent.
"""
import json
from pathlib import Path

import pytest

from agenticsbom.tools import grype, runner


def outcome(stdout="", returncode=0, error=None, truncated=False, stderr=""):
    return runner.ToolOutcome(tool="grype", returncode=returncode, stdout=stdout,
                              stderr=stderr, error=error, truncated=truncated)


def fake_run(result):
    return lambda *a, **k: result


def match(vuln_id="GHSA-aaaa-bbbb-cccc", name="pyyaml", version="5.3.1",
          severity="Critical", fixed=("5.4",), related=()):
    return {
        "vulnerability": {
            "id": vuln_id, "severity": severity,
            "dataSource": f"https://github.com/advisories/{vuln_id}",
            "fix": {"versions": list(fixed), "state": "fixed"},
        },
        "relatedVulnerabilities": [{"id": r} for r in related],
        "artifact": {"name": name, "version": version,
                     "purl": f"pkg:pypi/{name}@{version}"},
    }


def document(matches):
    return json.dumps({"matches": matches, "descriptor": {"name": "grype"}})


@pytest.fixture
def present(monkeypatch):
    monkeypatch.setattr(grype, "available", lambda: True)
    monkeypatch.setattr(runner, "version", lambda name, **k: "0.122.1")


# ------------------------------------------------------- l'outil est absent

def test_un_grype_absent_est_un_resultat_pas_une_erreur(monkeypatch):
    monkeypatch.setattr(grype, "available", lambda: False)
    result = grype.scan_sbom(Path("sbom.json"))
    assert result.available is False and "n'est pas installé" in result.error


def test_un_grype_absent_ne_renvoie_aucun_avis(monkeypatch):
    """Une comparaison inventée serait pire qu'une comparaison absente."""
    monkeypatch.setattr(grype, "available", lambda: False)
    assert grype.scan_sbom(Path("sbom.json")).matches == []


def test_un_echec_est_rapporte_avec_son_code(present):
    result = grype.scan_sbom(Path("x"),
                             run=fake_run(outcome(returncode=1, stderr="sbom illisible")))
    assert not result.ok and "code 1" in result.error


def test_une_sortie_tronquee_est_refusee(present):
    result = grype.scan_sbom(Path("x"), run=fake_run(outcome(stdout="{}", truncated=True)))
    assert not result.ok and "tronquée" in result.error


def test_une_sortie_illisible_est_refusee(present):
    result = grype.scan_sbom(Path("x"), run=fake_run(outcome(stdout="pas du json")))
    assert not result.ok and "illisible" in result.error


# ------------------------------------------------------------- la lecture

def test_les_avis_sont_lus(present):
    result = grype.scan_sbom(Path("x"), run=fake_run(outcome(stdout=document([match()]))))
    assert result.ok and len(result.matches) == 1
    avis = result.matches[0]
    assert avis.vuln_id == "GHSA-aaaa-bbbb-cccc" and avis.package == "pyyaml"
    assert avis.fixed_versions == ["5.4"] and avis.severity == "Critical"


def test_les_alias_publies_par_grype_sont_conserves(present):
    """Ce sont eux qui permettent un rapprochement démontré, sans supposition."""
    sortie = document([match(related=("CVE-2020-14343", "PYSEC-2021-142"))])
    result = grype.scan_sbom(Path("x"), run=fake_run(outcome(stdout=sortie)))
    assert result.matches[0].aliases == ["CVE-2020-14343", "PYSEC-2021-142"]


def test_la_version_de_l_outil_est_relevee(present):
    result = grype.scan_sbom(Path("x"), run=fake_run(outcome(stdout=document([]))))
    assert result.tool_version == "0.122.1"


def test_un_document_sans_liste_de_resultats_est_signale():
    matches, error = grype.parse({"descriptor": {}})
    assert matches == [] and "matches" in error


def test_un_document_demesure_est_refuse():
    matches, error = grype.parse({"matches": [match()] * (grype.MAX_MATCHES + 1)})
    assert matches == [] and "trop grand" in error


def test_un_avis_sans_identifiant_est_ecarte():
    """Un avis sans identifiant n'est pas un avis."""
    casse = match()
    casse["vulnerability"]["id"] = ""
    matches, _ = grype.parse({"matches": [casse, match(vuln_id="GHSA-ok")]})
    assert [m.vuln_id for m in matches] == ["GHSA-ok"]


def test_un_avis_sans_paquet_est_ecarte():
    casse = match()
    casse["artifact"] = {"version": "1.0"}
    matches, _ = grype.parse({"matches": [casse]})
    assert matches == []


def test_une_entree_mal_formee_est_ignoree():
    matches, _ = grype.parse({"matches": ["texte", {"vulnerability": "x"}, match()]})
    assert len(matches) == 1


def test_un_correctif_absent_ne_devient_pas_une_liste_vide_inventee():
    sans = match()
    sans["vulnerability"]["fix"] = None
    matches, _ = grype.parse({"matches": [sans]})
    assert matches[0].fixed_versions == []


# ------------------------------------------------- la sortie est non fiable

def test_un_caractere_invisible_dans_un_identifiant_est_nettoye():
    """Le caractere est ecrit en echappement : un bidi litteral dans nos propres
    sources est interdit par le test d'architecture, et c'est lui qui a attrape
    cette ligne quand elle avait ete ecrite autrement."""
    # chr() plutot qu'un echappement : aucune chaine de ce fichier ne doit
    # contenir le caractere lui-meme, et une sequence "\u..." est
    # trop facile a convertir par accident en l'ecrivant.
    bidi = chr(0x202E)
    matches, _ = grype.parse({"matches": [match(vuln_id="GHSA-aaa" + bidi + "bbb")]})
    assert bidi not in matches[0].vuln_id


def test_un_nom_de_paquet_demesure_est_borne():
    matches, _ = grype.parse({"matches": [match(name="x" * 5000)]})
    assert len(matches[0].package) <= 200


# ------------------------------------------------------------ la comparaison

def ours(vuln_id, aliases=()):
    return {"vuln_id": vuln_id, "aliases": list(aliases), "purl": "pkg:pypi/a@1"}


def test_un_avis_vu_des_deux_cotes_est_compte_une_fois():
    result = grype.compare([ours("GHSA-1")], [grype.GrypeMatch(
        vuln_id="GHSA-1", package="a", version="1", purl=None, severity="High")])
    assert result["both"] == 1
    assert result["n_only_ours"] == 0 == result["n_only_grype"]


def test_le_rapprochement_passe_par_les_alias_que_grype_publie():
    """Grype rapporte un GHSA ; nous avons le PYSEC. Ce sont les alias qui l'établissent."""
    nous = [ours("PYSEC-2021-142")]
    eux = [grype.GrypeMatch(vuln_id="GHSA-1", package="a", version="1", purl=None,
                            severity="High", aliases=["PYSEC-2021-142"])]
    assert grype.compare(nous, eux)["both"] == 1


def test_le_rapprochement_passe_aussi_par_nos_propres_alias():
    nous = [ours("PYSEC-1", aliases=["GHSA-1"])]
    eux = [grype.GrypeMatch(vuln_id="GHSA-1", package="a", version="1", purl=None,
                            severity="High")]
    assert grype.compare(nous, eux)["both"] == 1


def test_aucun_rapprochement_par_nom_de_paquet():
    """Deux avis sur le même paquet ne sont pas le même avis."""
    nous = [ours("GHSA-1")]
    eux = [grype.GrypeMatch(vuln_id="GHSA-2", package="a", version="1", purl=None,
                            severity="High")]
    result = grype.compare(nous, eux)
    assert result["both"] == 0
    assert result["n_only_ours"] == 1 and result["n_only_grype"] == 1


def test_aucun_avis_n_est_supprime():
    nous = [ours("GHSA-1"), ours("GHSA-2")]
    eux = [grype.GrypeMatch(vuln_id="GHSA-2", package="a", version="1", purl=None,
                            severity="Low"),
           grype.GrypeMatch(vuln_id="GHSA-3", package="a", version="1", purl=None,
                            severity="Low")]
    result = grype.compare(nous, eux)
    assert result["ours"] == 2 and result["grype"] == 2
    assert result["n_only_ours"] == 1 and result["n_only_grype"] == 1


def test_les_severites_de_grype_sont_conservees_telles_quelles():
    """Elles ne sont jamais traduites en priorité : la priorité reste la nôtre."""
    eux = [grype.GrypeMatch(vuln_id=f"GHSA-{i}", package="a", version="1", purl=None,
                            severity=s)
           for i, s in enumerate(["Critical", "High", "High", "Low"])]
    assert grype.compare([], eux)["grype_severities"] == {"Critical": 1, "High": 2,
                                                          "Low": 1}


def test_une_severite_absente_devient_inconnue():
    eux = [grype.GrypeMatch(vuln_id="GHSA-1", package="a", version="1", purl=None,
                            severity=None)]
    assert grype.compare([], eux)["grype_severities"] == {"Unknown": 1}


def test_les_listes_d_ecart_sont_bornees():
    nous = [ours(f"GHSA-{i}") for i in range(200)]
    result = grype.compare(nous, [])
    assert len(result["only_ours"]) <= 50 and result["n_only_ours"] == 200


def test_la_note_rappelle_que_deux_sources_ne_font_pas_deux_confirmations():
    result = grype.compare([], [])
    assert "n'a pas été établi deux fois" in result["note"]


# --------------------------------------------------------------- avec Grype

@pytest.mark.live
def test_grype_reel_analyse_un_sbom_du_depot():
    """Lance le vrai Grype. S'ignore si l'outil est absent."""
    if not grype.available():
        pytest.skip("grype n'est pas installé sur ce poste")
    sbom = (Path(__file__).resolve().parents[2] / "output" / "scans" /
            "trois-sources" / "sbom.cdx.json")
    if not sbom.is_file():
        pytest.skip("aucun SBOM produit à analyser")
    result = grype.scan_sbom(sbom)
    assert result.ok, result.error
    assert result.matches, "grype devrait trouver des avis sur ce SBOM volontairement ancien"
