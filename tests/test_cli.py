
import pytest

from agenticsbom.cli import build_report, run_scan
from agenticsbom.runtime.contracts import RunStatus
from helpers import comp, make_sbom

from agenticsbom.orchestration.routing import REQUIRED_SECTIONS



def test_run_scan_rejects_python_version_with_all_variants(tmp_path):
    with pytest.raises(
        ValueError,
        match="--python-version ne peut pas être utilisé",
    ):
        run_scan(
            tmp_path,
            settings=None,
            resolution_mode="all_variants",
            python_version="3.11",
        )

def test_build_report_preserves_all_variants_metadata(tmp_path):
    jinja2 = "pkg:pypi/jinja2@2.10"
    old = "pkg:pypi/markupsafe@2.1.5"
    new = "pkg:pypi/markupsafe@3.0.4"

    sbom = make_sbom(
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
                "parent_purl": "root",
                "child_purl": jinja2,
            },
            {
                "parent_purl": jinja2,
                "child_purl": old,
                "dependency_marker": "python_full_version < '3.9'",
            },
            {
                "parent_purl": jinja2,
                "child_purl": new,
                "dependency_marker": "python_full_version >= '3.9'",
            },
        ],
    )

    state = {
        "sbom": sbom,
        "run_status": RunStatus.COMPLETED_PARTIAL,
    }

    report = build_report("test-all-variants", tmp_path, state)

    assert report["sbom"]["resolution_mode"] == "all_variants"

    assert report["sbom"]["conditional_edges"] == [
        edge.model_dump(mode="json")
        for edge in sbom.conditional_edges
    ]

    assert report["sbom"]["edges"] == []



def test_build_report_marks_complete_narrative_as_validated(tmp_path):
    state = {
        "sbom": make_sbom(),
        "run_status": RunStatus.COMPLETED,
        "sections": {name: object() for name in REQUIRED_SECTIONS},
        "a5_validation_errors": {},
        "a5_validation_warnings": {},
    }

    report = build_report("valid-narrative", tmp_path, state)

    validation = report["narrative_validation"]
    assert validation["status"] == "VALIDATED"
    assert validation["missing_sections"] == []
    assert validation["invalid_sections"] == {}


def test_build_report_marks_invalid_narrative_and_preserves_errors(tmp_path):
    state = {
        "sbom": make_sbom(),
        "run_status": RunStatus.COMPLETED,
        "sections": {name: None for name in REQUIRED_SECTIONS},
        "a5_validation_errors": {
            "executive_summary": ["Unsupported CVE identifier"]
        },
        "a5_validation_warnings": {
            "methodology": ["Number written in words"]
        },
    }

    report = build_report("invalid-narrative", tmp_path, state)

    validation = report["narrative_validation"]
    assert validation["status"] == "INVALID"
    assert validation["invalid_sections"] == {
        "executive_summary": ["Unsupported CVE identifier"]
    }
    assert validation["warnings"] == {
        "methodology": ["Number written in words"]
    }


def test_build_report_marks_missing_narrative_sections_as_invalid(tmp_path):
    state = {
        "sbom": make_sbom(),
        "run_status": RunStatus.COMPLETED,
        "sections": {},
        "a5_validation_errors": {},
        "a5_validation_warnings": {},
    }

    report = build_report("missing-narrative", tmp_path, state)

    validation = report["narrative_validation"]
    assert validation["status"] == "INVALID"
    assert validation["missing_sections"] == list(REQUIRED_SECTIONS)

def test_run_scan_reports_syft_not_requested_when_disabled(monkeypatch, tmp_path):
    from agenticsbom import cli

    class FakeNodes:
        cyclonedx = None

        def mapping(self):
            return {}

    class FakeGraph:
        def invoke(self, state, config):
            # Le graphe ne fournit aucun résultat Syft.
            return state

    monkeypatch.setattr(cli, "RealNodes", lambda *args, **kwargs: FakeNodes())
    monkeypatch.setattr(cli, "build_scan_graph", lambda mapping: FakeGraph())
    monkeypatch.setattr(
        cli,
        "build_report",
        lambda scan_id, root, state: {"status": "COMPLETED"},
    )

    report = cli.run_scan(
        tmp_path,
        settings=cli.Settings.from_env({}),
        use_syft=False,
    )

    assert report["syft"]["queried"] is False
    assert report["syft"]["available"] is False
    assert report["syft"]["status"] == "NOT_REQUESTED"
    assert report["syft"]["components"] == []
    assert report["syft"]["n_components"] == 0
    assert report["syft"]["comparison"] is None
    assert report["syft"]["error"] is None
    assert report["grype"] == {"queried": False}

def test_run_scan_uses_original_vulnerabilities_for_grype_comparison(
    monkeypatch,
    tmp_path,
):
    from agenticsbom import cli

    original_vulnerability = {
        "vuln_id": "CVE-2025-1234",
        "aliases": [],
        "purl": "pkg:pypi/example@1.0",
    }

    class FakeVulnerability:
        def model_dump(self, mode="python"):
            return original_vulnerability

    class FakeNodes:
        cyclonedx = None
        grype_result = object()
        grype_comparison_vulnerabilities = [
            FakeVulnerability()
        ]

        def __init__(self, *args, **kwargs):
            pass

        def mapping(self):
            return {}

    class FakeGraph:
        def invoke(self, state, config):
            return state

    captured = {}

    def fake_grype_result_section(result, vulnerabilities):
        captured["result"] = result
        captured["vulnerabilities"] = vulnerabilities
        return {"queried": True}

    monkeypatch.setattr(cli, "RealNodes", FakeNodes)
    monkeypatch.setattr(
        cli,
        "build_scan_graph",
        lambda mapping: FakeGraph(),
    )
    monkeypatch.setattr(
        cli,
        "build_report",
        lambda scan_id, root, state: {
            "status": "COMPLETED",
            "vulnerabilities": [
                original_vulnerability,
                {
                    "vuln_id": "GRYPE-ONLY-999",
                    "aliases": [],
                    "purl": "pkg:pypi/other@1.0",
                },
            ],
        },
    )
    monkeypatch.setattr(
        cli,
        "grype_result_section",
        fake_grype_result_section,
    )

    report = cli.run_scan(
        tmp_path,
        settings=cli.Settings.from_env({}),
        use_grype=True,
    )

    assert report["grype"] == {"queried": True}

    assert captured["vulnerabilities"] == [
        original_vulnerability
    ]

    assert captured["vulnerabilities"] != report["vulnerabilities"]
