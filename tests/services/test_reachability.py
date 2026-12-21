"""Package-level reachability (tasks E4-01 to E4-04).

This is the analysis the research question is about: does knowing that a vulnerable
package is *used* change the picture compared with knowing it is merely *present*.
"""
import pytest

from agenticsbom.schemas import AnalysisTarget, ReachabilityStatus
from agenticsbom.services import reachability, sbom_builder
from agenticsbom.tools import lockfiles, python_imports
from agenticsbom.services.names import import_names
from agenticsbom.tools.python_imports import scan_imports
from helpers import make_vuln

TARGET = AnalysisTarget(target_type="REPOSITORY", location="C:/projects/demo")

LOCK = """
version = 1

[[package]]
name = "demo"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "requests" },
    { name = "pyyaml" },
]

[[package]]
name = "requests"
version = "2.31.0"
dependencies = [
    { name = "urllib3" },
]

[[package]]
name = "urllib3"
version = "2.0.7"

[[package]]
name = "pyyaml"
version = "5.3.1"
"""


def project(tmp_path, sources):
    (tmp_path / "uv.lock").write_text(LOCK, encoding="utf-8")
    for name, content in sources.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    sbom = sbom_builder.build(lockfiles.parse(tmp_path / "uv.lock"), TARGET)
    return sbom, scan_imports(tmp_path)


def analyse(tmp_path, sources, package="pyyaml", version="5.3.1"):
    sbom, scan = project(tmp_path, sources)
    vuln = make_vuln(purl=f"pkg:pypi/{package}@{version}", package=package,
                     installed_version=version)
    return reachability.analyse(vuln, sbom, scan, analysed_scope=["."])


# ================================================================ name mapping
class TestImportNames:
    @pytest.mark.parametrize("distribution, expected", [
        ("PyYAML", "yaml"), ("Pillow", "PIL"), ("beautifulsoup4", "bs4"),
        ("scikit-learn", "sklearn"),
    ])
    def test_the_alias_table_handles_the_known_mismatches(self, distribution, expected):
        names, how = import_names(distribution)
        assert expected in names and how == "ALIAS_TABLE"

    def test_the_convention_is_marked_as_such(self):
        """`-` becomes `_`: right most of the time, so it is used but labelled."""
        names, how = import_names("my-package")
        assert names == ("my_package",) and how == "CONVENTION"

    def test_an_empty_name_gives_nothing(self):
        assert import_names("")[1] == "UNKNOWN"


# ===================================================================== imports
class TestImportScan:
    def test_imports_are_found_with_their_place(self, tmp_path):
        _, scan = project(tmp_path, {"app.py": "import os\nimport yaml\n"})
        site = scan.first_for("yaml")
        assert site.file == "app.py" and site.line == 2

    def test_from_imports_count(self, tmp_path):
        _, scan = project(tmp_path, {"app.py": "from yaml import safe_load\n"})
        assert scan.first_for("yaml") is not None

    def test_relative_imports_are_not_dependencies(self, tmp_path):
        _, scan = project(tmp_path, {"app.py": "from . import helpers\n"})
        assert scan.roots == set()

    def test_a_file_that_does_not_compile_is_reported_not_run(self, tmp_path):
        _, scan = project(tmp_path, {"broken.py": "def (\n"})
        assert scan.unreadable and "broken.py" in scan.unreadable[0]

    def test_virtual_environments_are_skipped(self, tmp_path):
        _, scan = project(tmp_path, {".venv/lib/thing.py": "import yaml\n"})
        assert scan.first_for("yaml") is None


# ===================================================== the four reachabilities
class TestStatuses:
    def test_an_imported_package_is_potentially_used(self, tmp_path):
        finding = analyse(tmp_path, {"app.py": "import yaml\n"})
        assert finding.status is ReachabilityStatus.POTENTIALLY_USED
        assert finding.evidence[0].kind == "IMPORT" and finding.evidence[0].file == "app.py"

    def test_it_is_never_claimed_reachable_from_an_import(self, tmp_path):
        """REACHABLE would require showing the vulnerable function is called."""
        finding = analyse(tmp_path, {"app.py": "import yaml\n"})
        assert finding.status is not ReachabilityStatus.REACHABLE

    def test_an_unused_package_is_not_demonstrated(self, tmp_path):
        finding = analyse(tmp_path, {"app.py": "import os\n"})
        assert finding.status is ReachabilityStatus.NOT_DEMONSTRATED

    def test_not_demonstrated_says_it_is_not_a_proof_of_safety(self, tmp_path):
        finding = analyse(tmp_path, {"app.py": "import os\n"})
        assert "not a proof" in finding.confidence_justification
        assert finding.analyzed_scope and finding.limitations

    def test_a_transitive_package_is_reached_through_its_parent(self, tmp_path):
        finding = analyse(tmp_path, {"app.py": "import requests\n"},
                          package="urllib3", version="2.0.7")
        assert finding.status is ReachabilityStatus.POTENTIALLY_USED
        kinds = {evidence.kind for evidence in finding.evidence}
        assert kinds == {"PARENT_IMPORT", "DEPENDENCY_PATH"}

    def test_the_dependency_path_is_given(self, tmp_path):
        finding = analyse(tmp_path, {"app.py": "import requests\n"},
                          package="urllib3", version="2.0.7")
        assert finding.dependency_paths == [["pkg:pypi/requests@2.31.0",
                                             "pkg:pypi/urllib3@2.0.7"]]

    def test_a_transitive_package_whose_parent_is_unused(self, tmp_path):
        finding = analyse(tmp_path, {"app.py": "import os\n"},
                          package="urllib3", version="2.0.7")
        assert finding.status is ReachabilityStatus.NOT_DEMONSTRATED

    def test_no_source_at_all_is_unknown_not_safe(self, tmp_path):
        """Nothing was analysed, so nothing can be concluded."""
        finding = analyse(tmp_path, {})
        assert finding.status is ReachabilityStatus.UNKNOWN
        assert "no Python file" in " ".join(finding.limitations)


# ================================================================== honesty
class TestHonesty:
    def test_a_name_found_by_convention_is_flagged(self, tmp_path):
        finding = analyse(tmp_path, {"app.py": "import os\n"},
                          package="urllib3", version="2.0.7")
        assert any("convention" in limit for limit in finding.limitations)

    def test_an_alias_table_hit_is_more_confident(self, tmp_path):
        """`pyyaml` -> `yaml` is a verified mapping, not a guess."""
        finding = analyse(tmp_path, {"app.py": "import yaml\n"})
        assert finding.confidence == "MEDIUM"

    def test_static_analysis_states_its_blind_spot(self, tmp_path):
        finding = analyse(tmp_path, {"app.py": "import os\n"})
        assert any("dynamic import" in limit for limit in finding.limitations)

    def test_the_summary_never_merges_unknown_with_not_demonstrated(self):
        counts = reachability.summarise([])
        assert counts["UNKNOWN"] == 0 and counts["NOT_DEMONSTRATED"] == 0
        assert set(counts) == {s.value for s in ReachabilityStatus}

class TestAllVariantsReachability:
    def test_all_variants_always_returns_unknown_even_when_imported(self, tmp_path):
        (tmp_path / "uv.lock").write_text(LOCK, encoding="utf-8")
        (tmp_path / "app.py").write_text("import yaml\n", encoding="utf-8")

        parsed = lockfiles.parse(
            tmp_path / "uv.lock",
            resolution_mode="all_variants",
        )
        sbom = sbom_builder.build(parsed, TARGET)
        scan = scan_imports(tmp_path)

        vuln = make_vuln(
            purl="pkg:pypi/pyyaml@5.3.1",
            package="pyyaml",
            installed_version="5.3.1",
        )

        finding = reachability.analyse(
            vuln, sbom, scan, analysed_scope=["."]
        )

        assert finding.status is ReachabilityStatus.UNKNOWN
        assert any(
            "environment" in limitation.lower()
            or "variant" in limitation.lower()
            for limitation in finding.limitations
        )
