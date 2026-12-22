"""CycloneDX export (task E2-07)."""
import json
from datetime import datetime, timezone

import pytest

from agenticsbom.reporting import cyclonedx
from agenticsbom.schemas import AnalysisTarget, ReachabilityFinding, ROOT
from agenticsbom.services import sbom_builder
from agenticsbom.tools import lockfiles
from helpers import comp, finding_kwargs, make_sbom, make_vuln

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
version = "2.31.0"
dependencies = [{ name = "urllib3" }]

[[package]]
name = "urllib3"
version = "2.0.7"
"""


@pytest.fixture
def sbom(tmp_path):
    (tmp_path / "uv.lock").write_text(LOCK, encoding="utf-8")
    return sbom_builder.build(lockfiles.parse(tmp_path / "uv.lock"), TARGET)

@pytest.fixture
def all_variants_sbom():
    jinja2 = "pkg:pypi/jinja2@2.10"
    old = "pkg:pypi/markupsafe@2.1.5"
    new = "pkg:pypi/markupsafe@3.0.4"

    return make_sbom(
        components=[
            comp(jinja2, "UNKNOWN", version="2.10", depth=None),
            comp(old, "UNKNOWN", version="2.1.5", depth=None),
            comp(new, "UNKNOWN", version="3.0.4", depth=None),
        ],
        edges=[],
        status="PARTIAL",
        qkw={
            "limitations": [
                "Dependency graph depends on the Python environment."
            ],
        },
        resolution_mode="all_variants",
        conditional_edges=[
            {
                "parent_purl": ROOT,
                "child_purl": jinja2,
            },
            {
                "parent_purl": jinja2,
                "child_purl": old,
                "dependency_marker": "python_full_version < '3.9'",
                "child_markers": ["python_full_version < '3.9'"],
            },
            {
                "parent_purl": jinja2,
                "child_purl": new,
                "dependency_marker": "python_full_version >= '3.9'",
                "child_markers": ["python_full_version >= '3.9'"],
            },
        ],
    )


def finding(status="NOT_DEMONSTRATED", purl="pkg:pypi/urllib3@2.0.7"):
    kwargs = dict(status=status, purl=purl, vuln_id="CVE-2020-14343")
    if status == "NOT_DEMONSTRATED":
        kwargs["analyzed_scope"] = ["."]
    if status == "POTENTIALLY_USED":   # the contract requires the import evidence
        kwargs["evidence"] = [{"kind": "IMPORT", "file": "app.py", "line": 1,
                               "detail": "imported"}]
        kwargs["dependency_paths"] = [["pkg:pypi/requests@2.31.0", purl]]
    return ReachabilityFinding(**finding_kwargs(**kwargs))


class TestDocument:
    def test_it_declares_itself_as_cyclonedx(self, sbom):
        document = cyclonedx.build(sbom, timestamp=STAMP)
        assert document["bomFormat"] == "CycloneDX" and document["specVersion"] == "1.5"

    def test_every_component_is_listed_with_its_purl(self, sbom):
        document = cyclonedx.build(sbom, timestamp=STAMP)
        purls = {entry["purl"] for entry in document["components"]}
        assert purls == {"pkg:pypi/requests@2.31.0", "pkg:pypi/urllib3@2.0.7"}

    def test_the_dependency_graph_is_exported_not_just_a_flat_list(self, sbom):
        """A consumer must be able to see that urllib3 is transitive."""
        document = cyclonedx.build(sbom, timestamp=STAMP, project_name="demo")
        graph = {entry["ref"]: entry["dependsOn"] for entry in document["dependencies"]}
        assert graph["pkg:pypi/requests@2.31.0"] == ["pkg:pypi/urllib3@2.0.7"]
        assert graph["demo@root"] == ["pkg:pypi/requests@2.31.0"]

    def test_the_sbom_quality_travels_with_the_document(self, sbom):
        properties = cyclonedx.build(sbom, timestamp=STAMP)["metadata"]["properties"]
        names = {entry["name"] for entry in properties}
        assert "agenticsbom:sbom_quality" in names

    def test_the_tool_identifies_itself(self, sbom):
        tools = cyclonedx.build(sbom, timestamp=STAMP)["metadata"]["tools"]
        assert tools[0]["name"] == "agenticsbom"


class TestVulnerabilities:
    def vuln(self):
        return make_vuln(purl="pkg:pypi/urllib3@2.0.7", package="urllib3",
                         installed_version="2.0.7", cvss=[{
                             "score": 9.8, "version": "3.1", "source": "OSV",
                             "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}])

    def test_a_vulnerability_points_at_the_package_it_affects(self, sbom):
        document = cyclonedx.build(sbom, [self.vuln()], timestamp=STAMP)
        entry = document["vulnerabilities"][0]
        assert entry["affects"] == [{"ref": "pkg:pypi/urllib3@2.0.7"}]

    def test_the_cvss_rating_is_exported(self, sbom):
        entry = cyclonedx.build(sbom, [self.vuln()], timestamp=STAMP)["vulnerabilities"][0]
        rating = entry["ratings"][0]
        assert rating["score"] == 9.8 and rating["severity"] == "critical"
        assert rating["method"] == "CVSSv31"

    def test_no_vulnerability_key_when_there_is_none(self, sbom):
        assert "vulnerabilities" not in cyclonedx.build(sbom, timestamp=STAMP)

    def test_a_not_demonstrated_finding_is_in_triage_never_not_affected(self, sbom):
        """The VEX state the project refuses to emit."""
        key = "CVE-2020-14343|pkg:pypi/urllib3@2.0.7"
        document = cyclonedx.build(sbom, [self.vuln()], {key: finding()}, timestamp=STAMP)
        analysis = document["vulnerabilities"][0]["analysis"]
        assert analysis["state"] == "in_triage" and analysis["state"] != "not_affected"

    def test_the_reachability_status_travels_as_a_property(self, sbom):
        key = "CVE-2020-14343|pkg:pypi/urllib3@2.0.7"
        document = cyclonedx.build(sbom, [self.vuln()],
                                   {key: finding("POTENTIALLY_USED")}, timestamp=STAMP)
        properties = {p["name"]: p["value"]
                      for p in document["vulnerabilities"][0]["properties"]}
        assert properties["agenticsbom:reachability"] == "POTENTIALLY_USED"
        assert properties["agenticsbom:analysis_level"] == "PACKAGE_LEVEL"

    def test_the_limitations_are_carried_into_the_detail(self, sbom):
        key = "CVE-2020-14343|pkg:pypi/urllib3@2.0.7"
        document = cyclonedx.build(sbom, [self.vuln()], {key: finding()}, timestamp=STAMP)
        assert "Limitations" in document["vulnerabilities"][0]["analysis"]["detail"]


class TestDeterminism:
    def test_two_exports_of_the_same_scan_are_identical(self, sbom):
        first = cyclonedx.dumps(cyclonedx.build(sbom, timestamp=STAMP))
        second = cyclonedx.dumps(cyclonedx.build(sbom, timestamp=STAMP))
        assert first == second

    def test_the_serial_number_is_derived_from_the_content(self, sbom):
        one = cyclonedx.build(sbom, timestamp=STAMP)["serialNumber"]
        two = cyclonedx.build(sbom, [make_vuln()], timestamp=STAMP)["serialNumber"]
        assert one.startswith("urn:uuid:") and one != two

    def test_the_output_is_valid_json(self, sbom):
        assert json.loads(cyclonedx.dumps(cyclonedx.build(sbom, timestamp=STAMP)))


class TestAllVariantsExport:
    def test_resolution_mode_is_exported(self, all_variants_sbom):
        document = cyclonedx.build(
            all_variants_sbom,
            timestamp=STAMP,
        )

        properties = {
            item["name"]: item["value"]
            for item in document["metadata"]["properties"]
        }

        assert properties["agenticsbom:resolution_mode"] == "all_variants"

    def test_conditional_edges_are_exported_as_properties(
        self, all_variants_sbom
    ):
        document = cyclonedx.build(
            all_variants_sbom,
            timestamp=STAMP,
        )

        properties = document["metadata"]["properties"]
        exported = [
            json.loads(item["value"])
            for item in properties
            if item["name"] == "agenticsbom:conditional_edge"
        ]

        expected = [
            edge.model_dump(mode="json")
            for edge in all_variants_sbom.conditional_edges
        ]

        assert exported == expected

    def test_conditional_edges_are_not_exported_as_certain_dependencies(
        self, all_variants_sbom
    ):
        document = cyclonedx.build(
            all_variants_sbom,
            timestamp=STAMP,
        )

        assert document["dependencies"] == []

    def test_conditional_edge_markers_are_preserved(
        self, all_variants_sbom
    ):
        document = cyclonedx.build(
            all_variants_sbom,
            timestamp=STAMP,
        )

        exported = [
            json.loads(item["value"])
            for item in document["metadata"]["properties"]
            if item["name"] == "agenticsbom:conditional_edge"
        ]

        markers = {
            edge["dependency_marker"]
            for edge in exported
            if edge["dependency_marker"]
        }

        assert markers == {
            "python_full_version < '3.9'",
            "python_full_version >= '3.9'",
        }