from pathlib import Path

from agenticsbom.cli import RealNodes, _integrate_grype_matches
from agenticsbom.tools.grype import GrypeMatch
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


def test_a2_consolidate_without_primary_sbom():
    class OsvSyftSpy:
        def __init__(self):
            self.installed_versions = None

        def parse(self, record, installed):
            self.installed_versions = installed

            return [
                make_vuln(
                    purl="pkg:pypi/pyyaml@5.3.1",
                    installed_version="5.3.1",
                )
            ]

    osv = OsvSyftSpy()

    nodes = RealNodes(
        Path(__file__).resolve().parents[2],
        Settings.from_env({}),
        osv,
        nvd=None,
        nvd_max=0,
    )

    # Aucun SBOM principal.
    nodes.sbom = None

    # Un composant provenant uniquement de l'inventaire Syft.
    syft_packages = [
        {
            "name": "PyYAML",
            "version": "5.3.1",
            "purl": "pkg:pypi/pyyaml@5.3.1",
            "origin": "SYFT",
        }
    ]

    nodes.records = {
        "GHSA-test": {"id": "GHSA-test"}
    }
    nodes.nvd_results = {}

    result = nodes.a2_consolidate({
        "availability": {},
        "analysis_packages": syft_packages,
    })

    vuln_result = result["vuln_result"]

    # A2 a bien transmis le composant Syft à OSV.
    assert osv.installed_versions == {
        "pyyaml": ["5.3.1"]
    }

    # La vulnérabilité retournée par OSV est conservée.
    assert len(vuln_result.vulnerabilities) == 1
    assert vuln_result.vulnerabilities[0].installed_version == "5.3.1"

    # La qualité du SBOM principal reste honnête.
    assert vuln_result.sbom_quality == SBOMQuality.INSUFFICIENT_DATA


def test_integrate_grype_merges_matching_purl_and_identifier():
    vulnerability = make_vuln()

    match = GrypeMatch(
        vuln_id="GHSA-8q59-q68h-6hv4",
        package="pyyaml",
        version="5.3",
        purl="pkg:pypi/pyyaml@5.3",
        severity="High",
        aliases=["CVE-2020-14343"],
    )

    result = _integrate_grype_matches([vulnerability], [match])

    assert len(result) == 1

    merged = result[0]
    assert merged.purl == vulnerability.purl
    assert "GHSA-8q59-q68h-6hv4" in merged.aliases

    # La source GRYPE existante ne doit pas être ajoutée deux fois.
    grype_records = [
        record
        for record in merged.source_records
        if record.source.value == "GRYPE"
    ]
    assert len(grype_records) == 1


def test_integrate_grype_does_not_merge_different_purls():
    vulnerability = make_vuln()

    match = GrypeMatch(
        vuln_id="CVE-2020-14343",
        package="pyyaml",
        version="5.4",
        purl="pkg:pypi/pyyaml@5.4",
        severity="High",
        aliases=[],
    )

    result = _integrate_grype_matches([vulnerability], [match])

    assert len(result) == 2
    assert {item.purl for item in result} == {
        "pkg:pypi/pyyaml@5.3",
        "pkg:pypi/pyyaml@5.4",
    }


def test_integrate_grype_only_finding_requires_verification():
    match = GrypeMatch(
        vuln_id="CVE-2024-12345",
        package="requests",
        version="2.31.0",
        purl="pkg:pypi/requests@2.31.0",
        severity="Critical",
        fixed_versions=["2.32.0"],
        aliases=[],
    )

    result = _integrate_grype_matches([], [match])

    assert len(result) == 1

    vulnerability = result[0]

    assert vulnerability.vuln_id == "CVE-2024-12345"
    assert vulnerability.verification_level.value == "NEEDS_VERIFICATION"
    assert vulnerability.version_check.status.value == "UNDETERMINED"

    # La sévérité Grype ne devient pas un score CVSS.
    assert vulnerability.cvss == []

    # Les versions corrigées annoncées par Grype ne sont pas
    # considérées comme des versions corrigées vérifiées.
    assert vulnerability.fixed_versions == []

    assert vulnerability.affected_ranges == []
    assert vulnerability.missing_info


def test_integrate_grype_skips_matches_without_purl_or_version():
    matches = [
        GrypeMatch(
            vuln_id="CVE-2024-11111",
            package="requests",
            version="2.31.0",
            purl=None,
            severity="High",
        ),
        GrypeMatch(
            vuln_id="CVE-2024-22222",
            package="urllib3",
            version=None,
            purl="pkg:pypi/urllib3@2.0.0",
            severity="Medium",
        ),
    ]

    result = _integrate_grype_matches([], matches)

    assert result == []
