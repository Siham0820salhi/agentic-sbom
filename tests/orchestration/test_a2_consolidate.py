from pathlib import Path

from agenticsbom.cli import RealNodes
from agenticsbom.config import Settings
from agenticsbom.schemas import SBOMQuality
from helpers import comp, make_sbom, make_vuln


class OsvSpy:
    """Capture les versions transmises par A2 à OSV."""

    def __init__(self):
        self.installed_versions = None
        self.records_seen = []

    def parse(self, record, installed):
        self.records_seen.append(record)
        self.installed_versions = installed

        return [
            make_vuln(
                purl="pkg:pypi/pyyaml@5.3.1",
                installed_version="5.3.1",
            )
        ]


def test_a2_consolidate_preserves_all_installed_variants():
    components = [
        comp(
            "pkg:pypi/pyyaml@5.3.1",
            dep="UNKNOWN",
            version="5.3.1",
            depth=None,
        ),
        comp(
            "pkg:pypi/pyyaml@5.4",
            dep="UNKNOWN",
            version="5.4",
            depth=None,
        ),
    ]

    sbom = make_sbom(
        components=components,
        edges=[],
        status="PARTIAL",
        qkw={
            "limitations": [
                "All UV resolution variants are preserved."
            ]
        },
        resolution_mode="all_variants",
    )

    osv = OsvSpy()

    nodes = RealNodes(
        Path(__file__).resolve().parents[2],
        Settings.from_env({}),
        osv,
        nvd=None,
        nvd_max=0,
    )

    nodes.sbom = sbom
    nodes.records = {
        "GHSA-test": {"id": "GHSA-test"}
    }
    nodes.nvd_results = {}

    result = nodes.a2_consolidate({"availability": {}})

    assert osv.installed_versions == {
        "pyyaml": ["5.3.1", "5.4"]
    }

    assert len(osv.records_seen) == 1
    assert len(result["vuln_result"].vulnerabilities) == 1

    vulnerability = result["vuln_result"].vulnerabilities[0]
    assert vulnerability.purl == "pkg:pypi/pyyaml@5.3.1"
    assert vulnerability.installed_version == "5.3.1"
    assert result["vuln_result"].sbom_quality == SBOMQuality.PARTIAL


def test_a2_consolidate_keeps_vulnerabilities_for_multiple_variants():
    components = [
        comp(
            "pkg:pypi/pyyaml@5.3.1",
            dep="UNKNOWN",
            version="5.3.1",
        ),
        comp(
            "pkg:pypi/pyyaml@5.3.2",
            dep="UNKNOWN",
            version="5.3.2",
        ),
    ]

    sbom = make_sbom(
        components=components,
        edges=[],
        status="PARTIAL",
        qkw={"limitations": ["Multiple UV variants preserved."]},
        resolution_mode="all_variants",
    )

    class OsvMultiSpy:
        def parse(self, record, installed):
            return [
                make_vuln(
                    purl=f"pkg:pypi/pyyaml@{version}",
                    installed_version=version,
                )
                for version in installed["pyyaml"]
            ]

    nodes = RealNodes(
        Path(__file__).resolve().parents[2],
        Settings.from_env({}),
        OsvMultiSpy(),
        nvd=None,
        nvd_max=0,
    )
    nodes.sbom = sbom
    nodes.records = {"GHSA-test": {"id": "GHSA-test"}}
    nodes.nvd_results = {}

    result = nodes.a2_consolidate({"availability": {}})
    vulnerabilities = result["vuln_result"].vulnerabilities

    assert len(vulnerabilities) == 2
    assert {
        vulnerability.purl for vulnerability in vulnerabilities
    } == {
        "pkg:pypi/pyyaml@5.3.1",
        "pkg:pypi/pyyaml@5.3.2",
    }
