
import pytest

from agenticsbom.cli import build_report, run_scan
from agenticsbom.runtime.contracts import RunStatus
from helpers import comp, make_sbom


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
