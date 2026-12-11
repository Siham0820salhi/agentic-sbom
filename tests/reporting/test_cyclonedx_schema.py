"""Conformité du SBOM au **schéma officiel** CycloneDX 1.5.

« C'est du JSON valide » n'est pas « c'est du CycloneDX ». Ces tests confrontent les
documents produits par le projet aux schémas publiés par CycloneDX, versés dans
`tests/fixtures/cyclonedx/` pour que la vérification reste **hors ligne** et
reproductible : un test qui télécharge son schéma ne dit plus rien le jour où le réseau
manque, et peut changer d'avis sans que le code ait bougé.

Un validateur qui accepte tout ne prouve rien. La classe `TestLeValidateurDetecte`
existe donc pour le mettre à l'épreuve : elle casse volontairement un document valide et
exige que chaque défaut soit vu. Sans elle, les tests de conformité ci-dessous seraient
une signature sans lecture.

Limite relevée en écrivant ces tests : le schéma 1.5 **ne contraint pas** `specVersion`,
qui y est une simple chaîne. La conformité au schéma ne prouve donc pas que le document
déclare la bonne version — ce que le projet vérifie séparément.
"""
import copy
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

from agenticsbom.reporting import cyclonedx
from agenticsbom.schemas import (
    AnalysisTarget, CVSSScore, ReachabilityFinding,
)
from agenticsbom.services import sbom_builder
from agenticsbom.tools import lockfiles
from helpers import finding_kwargs, make_vuln

SCHEMAS = Path(__file__).resolve().parents[1] / "fixtures" / "cyclonedx"
STAMP = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
TARGET = AnalysisTarget(target_type="REPOSITORY", location="C:/projects/demo")

LOCK = """
version = 1

[[package]]
name = "demo"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "requests" }]

[[package]]
name = "requests"
version = "2.19.0"
dependencies = [{ name = "urllib3" }]

[[package]]
name = "urllib3"
version = "1.23"
"""


@pytest.fixture(scope="module")
def validator():
    """Le validateur officiel, schémas liés résolus localement."""
    if not SCHEMAS.is_dir():
        pytest.skip("schémas CycloneDX absents de tests/fixtures/cyclonedx")

    def charge(nom):
        return json.loads((SCHEMAS / nom).read_text(encoding="utf-8"))

    bom = charge("bom-1.5.schema.json")
    registry = Registry()
    for nom in ("spdx.schema.json", "jsf-0.82.schema.json"):
        contenu = charge(nom)
        ressource = Resource.from_contents(contenu, default_specification=DRAFT7)
        registry = registry.with_resource(nom, ressource)
        identifiant = contenu.get("$id")
        if identifiant:
            registry = registry.with_resource(identifiant, ressource)
    return Draft7Validator(bom, registry=registry)


@pytest.fixture
def sbom(tmp_path):
    (tmp_path / "uv.lock").write_text(LOCK, encoding="utf-8")
    return sbom_builder.build(lockfiles.parse(tmp_path / "uv.lock"), TARGET)


@pytest.fixture
def document(sbom):
    """Un document complet : composants, graphe, vulnérabilité notée et état VEX.

    La notation CVSS est fournie, sans quoi le document n'aurait pas de `ratings` et
    les sondes ne pourraient pas éprouver cette partie du schéma.
    """
    vulnerability = make_vuln(
        purl="pkg:pypi/urllib3@1.23", package="urllib3", installed_version="1.23",
        cvss=[CVSSScore(score=7.5, version="3.1", source="OSV",
                        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")])
    finding = ReachabilityFinding(**finding_kwargs(
        status="NOT_DEMONSTRATED", purl="pkg:pypi/urllib3@1.23",
        vuln_id=vulnerability.vuln_id, analyzed_scope=["."]))
    return cyclonedx.build(sbom, [vulnerability],
                           {f"{vulnerability.vuln_id}|{finding.purl}": finding},
                           timestamp=STAMP, project_name="demo")


def erreurs(validator, document):
    return sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))


# ----------------------------------------------- le validateur est réel

class TestLeValidateurDetecte:
    """Prouve que la validation voit quelque chose, avant de s'en servir.

    Chaque cas casse un document valide d'une façon différente. Si l'un d'eux passait,
    les tests de conformité ne vaudraient rien.
    """

    def test_un_champ_obligatoire_manquant(self, validator, document):
        casse = copy.deepcopy(document)
        casse.pop("bomFormat")
        assert erreurs(validator, casse)

    def test_un_format_qui_n_est_pas_cyclonedx(self, validator, document):
        casse = copy.deepcopy(document)
        casse["bomFormat"] = "SPDX"
        assert erreurs(validator, casse)

    def test_un_champ_inattendu_a_la_racine(self, validator, document):
        casse = copy.deepcopy(document)
        casse["champInvente"] = 1
        assert erreurs(validator, casse)

    def test_un_type_de_composant_inexistant(self, validator, document):
        casse = copy.deepcopy(document)
        casse["components"][0]["type"] = "banane"
        assert erreurs(validator, casse)

    def test_un_numero_de_serie_mal_forme(self, validator, document):
        casse = copy.deepcopy(document)
        casse["serialNumber"] = "pas-un-uuid"
        assert erreurs(validator, casse)

    def test_un_etat_vex_invente(self, validator, document):
        """C'est le champ que ce projet s'interdit de remplir à la légère."""
        casse = copy.deepcopy(document)
        casse["vulnerabilities"][0]["analysis"]["state"] = "totally_safe"
        assert erreurs(validator, casse)

    def test_une_severite_inventee(self, validator, document):
        casse = copy.deepcopy(document)
        casse["vulnerabilities"][0]["ratings"][0]["severity"] = "apocalyptique"
        assert erreurs(validator, casse)


# -------------------------------------------------------- la conformité

class TestConformite:
    def test_un_document_complet_est_conforme(self, validator, document):
        assert erreurs(validator, document) == []

    def test_un_document_sans_vulnerabilite_est_conforme(self, validator, sbom):
        """Le cas du projet témoin, et celui du mode hors ligne."""
        assert erreurs(validator, cyclonedx.build(sbom, timestamp=STAMP)) == []

    def test_un_inventaire_vide_est_conforme(self, validator, tmp_path):
        """Un scan qui ne trouve aucun fichier de dépendances doit rester exportable."""
        parsed = lockfiles.ParsedFile(path=str(tmp_path), kind="none")
        vide = sbom_builder.build(parsed, TARGET)
        assert erreurs(validator, cyclonedx.build(vide, timestamp=STAMP)) == []

    def test_le_document_reste_conforme_apres_serialisation(self, validator, document):
        """C'est le fichier écrit sur disque qui compte, pas l'objet en mémoire."""
        relu = json.loads(cyclonedx.dumps(document))
        assert erreurs(validator, relu) == []

    @pytest.mark.parametrize("statut", ["NOT_DEMONSTRATED", "POTENTIALLY_USED",
                                        "UNKNOWN"])
    def test_chaque_statut_d_atteignabilite_produit_un_document_conforme(
            self, validator, sbom, statut):
        vulnerability = make_vuln(purl="pkg:pypi/urllib3@1.23", package="urllib3",
                                  installed_version="1.23")
        extra = {}
        if statut == "NOT_DEMONSTRATED":
            extra["analyzed_scope"] = ["."]
        if statut == "POTENTIALLY_USED":
            extra["evidence"] = [{"kind": "IMPORT", "file": "app.py", "line": 1,
                                  "detail": "imported"}]
        finding = ReachabilityFinding(**finding_kwargs(
            status=statut, purl="pkg:pypi/urllib3@1.23",
            vuln_id=vulnerability.vuln_id, **extra))
        produit = cyclonedx.build(
            sbom, [vulnerability],
            {f"{vulnerability.vuln_id}|{finding.purl}": finding}, timestamp=STAMP)
        assert erreurs(validator, produit) == []


# ------------------------------------- ce que le schéma ne vérifie pas

class TestCeQueLeSchemaNeVerifiePas:
    """Le schéma laisse passer des choses que le projet, lui, s'impose."""

    def test_le_schema_accepte_n_importe_quelle_version_de_specification(
            self, validator, document):
        """Relevé en écrivant ces tests : `specVersion` y est une simple chaîne.

        La conformité au schéma ne prouve donc pas que le document annonce 1.5. Le
        test suivant s'en charge.
        """
        casse = copy.deepcopy(document)
        casse["specVersion"] = "9.9"
        assert erreurs(validator, casse) == [], (
            "si ce test échoue, le schéma contraint désormais specVersion : "
            "la vérification séparée ci-dessous peut être simplifiée")

    def test_le_projet_declare_bien_la_version_1_5(self, document):
        assert document["specVersion"] == "1.5" == cyclonedx.SPEC_VERSION

    def test_le_schema_autorise_not_affected_mais_le_projet_ne_l_emet_jamais(
            self, validator, document):
        """Le format permet de déclarer qu'une vulnérabilité n'affecte pas le produit.

        Le schéma l'accepte donc. C'est le projet qui refuse de l'écrire, et c'est une
        position, pas une contrainte du format.
        """
        permis = copy.deepcopy(document)
        permis["vulnerabilities"][0]["analysis"]["state"] = "not_affected"
        assert erreurs(validator, permis) == [], "le format l'autorise"
        assert document["vulnerabilities"][0]["analysis"]["state"] == "in_triage"


# ------------------------------------------ les documents réellement écrits

def test_les_sbom_produits_sur_ce_poste_sont_conformes(validator):
    """Valide les fichiers réellement écrits par des scans.

    Ils ne sont pas versionnés (`output/` est ignoré par git) : le test s'ignore donc
    sur un clone neuf. Quand ils existent, c'est la vérification la plus proche de ce
    qu'un consommateur recevrait.
    """
    racine = Path(__file__).resolve().parents[2] / "output" / "scans"
    fichiers = sorted(racine.glob("*/sbom.cdx.json")) if racine.is_dir() else []
    if not fichiers:
        pytest.skip("aucun SBOM produit sur ce poste ; lancez d'abord un scan")

    defauts = {}
    for fichier in fichiers:
        trouves = erreurs(validator, json.loads(fichier.read_text(encoding="utf-8")))
        if trouves:
            defauts[fichier.parent.name] = [e.message[:120] for e in trouves[:3]]
    assert defauts == {}, f"documents non conformes : {defauts}"
