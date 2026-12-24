"""Syft comme second avis sur l'inventaire.

Deux propriétés comptent plus que les autres, et ce sont celles que la consigne du
projet impose : Syft **n'est jamais simulé** — s'il est absent, on le dit et on
s'arrête — et sa sortie est traitée comme une **donnée non fiable**, puisqu'elle vient
d'un outil tiers ayant lu des fichiers que nous n'avons pas écrits.

Le test marqué `live` lance le vrai Syft et s'ignore s'il n'est pas installé.
"""
import json

import pytest

from agenticsbom.tools import runner, syft
from agenticsbom.schemas import Component, Ecosystem


def outcome(stdout="", returncode=0, error=None, truncated=False, stderr=""):
    return runner.ToolOutcome(tool="syft", returncode=returncode, stdout=stdout,
                              stderr=stderr, error=error, truncated=truncated)


def fake_run(result):
    return lambda *a, **k: result


def document(components):
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.7",
                       "components": components})


@pytest.fixture
def present(monkeypatch):
    monkeypatch.setattr(syft, "available", lambda: True)
    monkeypatch.setattr(runner, "version", lambda name, **k: "1.57.2")


# ------------------------------------------------------- l'outil est absent

def test_un_syft_absent_est_un_resultat_pas_une_erreur(monkeypatch):
    monkeypatch.setattr(syft, "available", lambda: False)
    result = syft.scan("C:/projets/x")
    assert result.available is False and not result.ok
    assert "n'est pas installé" in result.error


def test_un_syft_absent_ne_renvoie_aucun_composant(monkeypatch):
    """Une comparaison inventée serait pire qu'une comparaison absente."""
    monkeypatch.setattr(syft, "available", lambda: False)
    assert syft.scan("C:/projets/x").components == []


def test_un_echec_de_syft_est_rapporte_avec_son_code(present):
    result = syft.scan("C:/x", run=fake_run(outcome(returncode=2, stderr="dossier vide")))
    assert not result.ok and "code 2" in result.error and "dossier vide" in result.error


def test_une_sortie_tronquee_est_refusee(present):
    result = syft.scan("C:/x", run=fake_run(outcome(stdout="{}", truncated=True)))
    assert not result.ok and "tronquée" in result.error


def test_une_sortie_illisible_est_refusee(present):
    result = syft.scan("C:/x", run=fake_run(outcome(stdout="ceci n'est pas du json")))
    assert not result.ok and "illisible" in result.error


def test_une_sortie_qui_n_est_pas_un_objet_est_refusee(present):
    result = syft.scan("C:/x", run=fake_run(outcome(stdout="[1, 2, 3]")))
    assert not result.ok and "objet JSON attendu" in result.error


# ----------------------------------------------------------- la lecture

def test_les_composants_sont_lus(present):
    sortie = document([{"name": "requests", "version": "2.19.0",
                        "purl": "pkg:pypi/requests@2.19.0"},
                       {"name": "urllib3", "version": "1.23"}])
    result = syft.scan("C:/x", run=fake_run(outcome(stdout=sortie)))
    assert result.ok and len(result.components) == 2
    assert result.components[0].purl == "pkg:pypi/requests@2.19.0"
    assert result.components[1].purl is None


def test_la_version_de_specification_est_relevee(present):
    """Syft écrit du CycloneDX à **sa** version, qui n'est pas celle que l'on exporte."""
    result = syft.scan("C:/x", run=fake_run(outcome(stdout=document([]))))
    assert result.spec_version == "1.7"


def test_la_version_de_l_outil_est_relevee(present):
    result = syft.scan("C:/x", run=fake_run(outcome(stdout=document([]))))
    assert result.tool_version == "1.57.2"


def test_un_document_sans_liste_de_composants_est_signale():
    components, error = syft.parse({"bomFormat": "CycloneDX"})
    assert components == [] and "components" in error


def test_un_document_demesure_est_refuse():
    enorme = [{"name": f"p{i}"} for i in range(syft.MAX_COMPONENTS + 1)]
    components, error = syft.parse({"components": enorme})
    assert components == [] and "trop grand" in error


def test_un_composant_sans_nom_est_ecarte_pas_invente():
    components, _ = syft.parse({"components": [{"version": "1.0"}, {"name": "ok"}]})
    assert [c.name for c in components] == ["ok"]


def test_une_entree_qui_n_est_pas_un_objet_est_ignoree():
    components, _ = syft.parse({"components": ["requests", {"name": "ok"}]})
    assert [c.name for c in components] == ["ok"]


# ------------------------------------------------- la sortie est non fiable

def test_un_caractere_invisible_dans_un_nom_est_nettoye():
    """Une marque bidi dans un nom de paquet peut inverser ce qu'un humain lit."""
    components, _ = syft.parse({"components": [{"name": "requests\u202egnp.exe"}]})
    assert "\u202e" not in components[0].name


def test_un_nom_demesure_est_borne():
    components, _ = syft.parse({"components": [{"name": "x" * 5000}]})
    assert len(components[0].name) <= 200


def test_un_purl_demesure_est_borne():
    components, _ = syft.parse({"components": [{"name": "a", "purl": "p" * 5000}]})
    assert len(components[0].purl) <= 400


# ------------------------------------------------------------ la comparaison

def comp(name, version):
    return {"name": name, "version": version}


def theirs(name, version):
    return syft.SyftComponent(name=name, version=version, purl=None)


def test_deux_inventaires_identiques_n_ont_aucun_ecart():
    result = syft.compare([comp("requests", "2.19.0")], [theirs("requests", "2.19.0")])
    assert result["common"] == 1 and result["n_only_ours"] == 0 == result["n_only_syft"]


def test_la_comparaison_accepte_les_composants_pydantic():
    component = Component(
        purl="pkg:pypi/requests@2.19.0",
        name="requests",
        version="2.19.0",
        ecosystem=Ecosystem.PYPI,
    )

    result = syft.compare(
        [component],
        [theirs("requests", "2.19.0")],
    )

    assert result["common"] == 1
    assert result["n_only_ours"] == 0
    assert result["n_only_syft"] == 0

def test_la_comparaison_ignore_la_casse():
    """`PyYAML` et `pyyaml` sont le même paquet ; un écart ici serait un faux écart."""
    result = syft.compare([comp("PyYAML", "5.3.1")], [theirs("pyyaml", "5.3.1")])
    assert result["common"] == 1


def test_la_comparaison_normalise_separateurs_selon_pep_503():
    result = syft.compare([comp("scikit_learn", "1.0")], [theirs("scikit-learn", "1.0")])
    assert result["common"] == 1


def test_la_comparaison_ne_supprime_pas_les_separateurs():
    """`py_yaml` devient `py-yaml`, qui n'est pas `pyyaml` : ce sont deux projets."""
    result = syft.compare([comp("py_yaml", "1.0")], [theirs("pyyaml", "1.0")])
    assert result["common"] == 0


def test_un_composant_que_nous_seuls_voyons_est_compte():
    result = syft.compare([comp("a", "1"), comp("b", "2")], [theirs("a", "1")])
    assert result["n_only_ours"] == 1 and "b@2" in result["only_ours"]


def test_un_composant_que_syft_seul_voit_est_compte():
    result = syft.compare([comp("a", "1")], [theirs("a", "1"), theirs("c", "3")])
    assert result["n_only_syft"] == 1 and "c@3" in result["only_syft"]


def test_une_version_absente_ne_fait_pas_coincider_deux_paquets():
    result = syft.compare([comp("a", None)], [theirs("a", "1.0")])
    assert result["common"] == 0


def test_les_listes_d_ecart_sont_bornees():
    nous = [comp(f"p{i}", "1") for i in range(200)]
    result = syft.compare(nous, [])
    assert len(result["only_ours"]) <= 50 and result["n_only_ours"] == 200


def test_la_comparaison_ne_declare_aucun_inventaire_juste():
    """Un écart est une question ouverte, pas un verdict."""
    result = syft.compare([comp("a", "1")], [theirs("b", "2")])
    assert "n'est déclaré juste" in result["note"]


# --------------------------------------------------------------- avec Syft

@pytest.mark.live
def test_syft_reel_inventorie_le_corpus():
    """Lance le vrai Syft sur un projet du dépôt. S'ignore si l'outil est absent."""
    from pathlib import Path
    if not syft.available():
        pytest.skip("syft n'est pas installé sur ce poste")
    racine = Path(__file__).resolve().parents[2] / "evaluation" / "corpus_locked" / "webapp"
    result = syft.scan(racine)
    assert result.ok, result.error
    assert any(c.name == "requests" for c in result.components)

def test_parse_ignore_les_fichiers_non_library():
    document = {
        "components": [
            {
                "name": "requests",
                "version": "2.32.3",
                "type": "library",
                "purl": "pkg:pypi/requests@2.32.3",
            },
            {
                "name": "/uv.lock",
                "type": "file",
            },
        ]
    }

    components, error = syft.parse(document)

    assert error is None
    assert len(components) == 1
    assert components[0].name == "requests"
