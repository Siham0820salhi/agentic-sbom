"""Dependency file reading and SBOM building (tasks E2-01, E2-02, E2-05, E2-06)."""
import pytest

from agenticsbom.schemas import AnalysisTarget, DependencyType, SBOMQuality
from agenticsbom.services import sbom_builder
from agenticsbom.services.names import canonical
from agenticsbom.tools import lockfiles

TARGET = AnalysisTarget(target_type="REPOSITORY", location="C:/projects/demo")

UV_LOCK = """
version = 1

[[package]]
name = "demo"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "requests" },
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
"""

POETRY_LOCK = """
[[package]]
name = "requests"
version = "2.31.0"

[package.dependencies]
urllib3 = ">=1.21.1"

[[package]]
name = "urllib3"
version = "2.0.7"
"""

PYPROJECT = """
[project]
name = "demo"
dependencies = ["requests>=2.0", "PyYAML==5.3.1"]
"""


def write(tmp_path, name, content):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


# ============================================================== normalisation
class TestCanonical:
    @pytest.mark.parametrize("raw", ["PyYAML", "pyyaml", "PYYAML", " PyYAML "])
    def test_case_does_not_matter(self, raw):
        assert canonical(raw) == "pyyaml"

    @pytest.mark.parametrize("raw", ["zope.interface", "zope_interface", "zope--interface"])
    def test_separators_normalise_to_a_dash(self, raw):
        """PEP 503: runs of `.`, `_` and `-` become a single dash. They are not removed,
        so `py_yaml` is a different project from `pyyaml`."""
        assert canonical(raw) == "zope-interface"


# ===================================================================== uv.lock
class TestUvLock:
    def parsed(self, tmp_path):
        return lockfiles.parse(write(tmp_path, "uv.lock", UV_LOCK))

    def test_the_project_itself_is_not_a_component(self, tmp_path):
        assert "demo" not in self.parsed(tmp_path).names

    def test_direct_and_transitive_are_distinguished(self, tmp_path):
        parsed = self.parsed(tmp_path)
        direct = {c.key for c in parsed.components if c.direct}
        assert direct == {"requests"}

    def test_edges_are_available(self, tmp_path):
        assert self.parsed(tmp_path).has_edges is True

    def test_the_sbom_is_complete(self, tmp_path):
        sbom = sbom_builder.build(self.parsed(tmp_path), TARGET)
        assert sbom.quality.status is SBOMQuality.COMPLETE
        assert sbom.quality.completeness_evidence

    def test_the_graph_has_the_real_chain(self, tmp_path):
        sbom = sbom_builder.build(self.parsed(tmp_path), TARGET)
        assert ("pkg:pypi/requests@2.31.0", "pkg:pypi/urllib3@2.0.7") in sbom.edges

    def test_depth_follows_the_chain(self, tmp_path):
        sbom = sbom_builder.build(self.parsed(tmp_path), TARGET)
        depths = {c.name: c.depth for c in sbom.components}
        assert depths == {"requests": 1, "urllib3": 2}

    def test_the_transitive_one_knows_its_parent(self, tmp_path):
        sbom = sbom_builder.build(self.parsed(tmp_path), TARGET)
        urllib = next(c for c in sbom.components if c.name == "urllib3")
        assert urllib.dependency_type is DependencyType.TRANSITIVE
        assert urllib.parent_purls == ["pkg:pypi/requests@2.31.0"]


# ================================================================ poetry.lock
class TestPoetryLock:
    def test_versions_and_edges_are_read(self, tmp_path):
        parsed = lockfiles.parse(write(tmp_path, "poetry.lock", POETRY_LOCK))
        sbom = sbom_builder.build(parsed, TARGET)
        assert len(sbom.components) == 2
        assert ("pkg:pypi/requests@2.31.0", "pkg:pypi/urllib3@2.0.7") in sbom.edges

    def test_the_missing_information_is_stated(self, tmp_path):
        parsed = lockfiles.parse(write(tmp_path, "poetry.lock", POETRY_LOCK))
        assert any("direct" in limit for limit in parsed.limitations)


# =========================================================== requirements.txt
class TestRequirements:
    def test_a_pinned_version_is_exact(self, tmp_path):
        parsed = lockfiles.parse(write(tmp_path, "requirements.txt", "PyYAML==5.3.1\n"))
        component = parsed.components[0]
        assert component.version == "5.3.1" and component.version_exact is True

    def test_a_constraint_is_not_a_version(self, tmp_path):
        """`>=2.0` is not a version: guessing one would create a false negative."""
        parsed = lockfiles.parse(write(tmp_path, "requirements.txt", "requests>=2.0\n"))
        component = parsed.components[0]
        assert component.version is None and component.version_exact is False

    def test_comments_and_options_are_ignored(self, tmp_path):
        content = "# comment\n-r other.txt\n--index-url https://x\nPyYAML==5.3.1\n\n"
        parsed = lockfiles.parse(write(tmp_path, "requirements.txt", content))
        assert [c.name for c in parsed.components] == ["PyYAML"]

    def test_extras_and_markers_are_tolerated(self, tmp_path):
        content = 'requests[security]==2.31.0 ; python_version >= "3.8"\n'
        parsed = lockfiles.parse(write(tmp_path, "requirements.txt", content))
        assert parsed.components[0].version == "2.31.0"

    def test_the_sbom_is_partial_not_complete(self, tmp_path):
        """No transitive dependency is known, so the inventory cannot be complete."""
        parsed = lockfiles.parse(write(tmp_path, "requirements.txt", "PyYAML==5.3.1\n"))
        quality = sbom_builder.build(parsed, TARGET).quality
        assert quality.status is SBOMQuality.PARTIAL
        assert any("transitive" in limit for limit in quality.limitations)

    def test_an_unpinned_version_is_counted_as_unknown(self, tmp_path):
        parsed = lockfiles.parse(write(tmp_path, "requirements.txt", "requests>=2.0\n"))
        quality = sbom_builder.build(parsed, TARGET).quality
        assert quality.n_unknown_versions == 1 and quality.n_exact_versions == 0


# =============================================================== pyproject.toml
class TestPyproject:
    def test_declared_dependencies_are_read(self, tmp_path):
        parsed = lockfiles.parse(write(tmp_path, "pyproject.toml", PYPROJECT))
        assert {c.key for c in parsed.components} == {"requests", "pyyaml"}

    def test_a_constraint_stays_unresolved(self, tmp_path):
        parsed = lockfiles.parse(write(tmp_path, "pyproject.toml", PYPROJECT))
        requests = next(c for c in parsed.components if c.key == "requests")
        assert requests.version is None

    def test_no_transitive_dependency_is_invented(self, tmp_path):
        parsed = lockfiles.parse(write(tmp_path, "pyproject.toml", PYPROJECT))
        sbom = sbom_builder.build(parsed, TARGET)
        assert all(c.dependency_type is DependencyType.DIRECT for c in sbom.components)


# ==================================================================== choosing
class TestChoosing:
    def test_a_lockfile_wins_over_a_manifest(self, tmp_path):
        write(tmp_path, "pyproject.toml", PYPROJECT)
        write(tmp_path, "uv.lock", UV_LOCK)
        assert lockfiles.best_file(tmp_path).name == "uv.lock"

    def test_requirements_wins_over_pyproject(self, tmp_path):
        write(tmp_path, "pyproject.toml", PYPROJECT)
        write(tmp_path, "requirements.txt", "a==1\n")
        assert lockfiles.best_file(tmp_path).name == "requirements.txt"

    def test_the_choice_is_reproducible(self, tmp_path):
        write(tmp_path, "uv.lock", UV_LOCK)
        write(tmp_path, "poetry.lock", POETRY_LOCK)
        assert lockfiles.best_file(tmp_path) == lockfiles.best_file(tmp_path)

    def test_a_project_without_any_file(self, tmp_path):
        assert lockfiles.best_file(tmp_path) is None


# ================================================================ empty input
class TestEmpty:
    def test_an_empty_file_gives_insufficient_data(self, tmp_path):
        parsed = lockfiles.parse(write(tmp_path, "requirements.txt", "# nothing\n"))
        quality = sbom_builder.build(parsed, TARGET).quality
        assert quality.status is SBOMQuality.INSUFFICIENT_DATA

    def test_versions_for_osv_only_include_known_ones(self, tmp_path):
        content = "PyYAML==5.3.1\nrequests>=2.0\n"
        parsed = lockfiles.parse(write(tmp_path, "requirements.txt", content))
        assert lockfiles.installed_versions(parsed.components) == {"pyyaml": "5.3.1"}
