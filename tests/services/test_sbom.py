"""Dependency file reading and SBOM building (tasks E2-01, E2-02, E2-05, E2-06)."""
import pytest

from agenticsbom.schemas import (
    ROOT,
    AnalysisTarget,
    DependencyType,
    SBOMQuality,
)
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
UV_LOCK_MARKERS = """
version = 1
requires-python = ">=3.8"
resolution-markers = [
    "python_full_version >= '3.9'",
    "python_full_version < '3.9'",
]

[[package]]
name = "demo"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "jinja2" },
]

[[package]]
name = "jinja2"
version = "2.10"
dependencies = [
    { name = "markupsafe", version = "2.1.5", marker = "python_full_version < '3.9'" },
    { name = "markupsafe", version = "3.0.4", marker = "python_full_version >= '3.9'" },
]

[[package]]
name = "markupsafe"
version = "2.1.5"
resolution-markers = ["python_full_version < '3.9'"]

[[package]]
name = "markupsafe"
version = "3.0.4"
resolution-markers = ["python_full_version >= '3.9'"]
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

class TestUvLockResolutions:
    def parsed(self, tmp_path, python_version):
        path = write(tmp_path, "uv.lock", UV_LOCK_MARKERS)
        return lockfiles.parse(path, python_version=python_version)

    def test_python_38_selects_old_markup_safe(self, tmp_path):
        parsed = self.parsed(tmp_path, "3.8")
        versions = {
            c.key: c.version
            for c in parsed.components
        }

        assert versions["markupsafe"] == "2.1.5"

    def test_python_311_selects_new_markup_safe(self, tmp_path):
        parsed = self.parsed(tmp_path, "3.11")
        versions = {
            c.key: c.version
            for c in parsed.components
        }

        assert versions["markupsafe"] == "3.0.4"

    def test_only_applicable_dependency_is_kept(self, tmp_path):
        parsed = self.parsed(tmp_path, "3.11")
        jinja = next(c for c in parsed.components if c.key == "jinja2")

        assert [dependency.key for dependency in jinja.dependencies] == ["markupsafe"]

    def test_conditional_lock_requires_target_python(self, tmp_path):
        path = write(tmp_path, "uv.lock", UV_LOCK_MARKERS)

        with pytest.raises(ValueError, match="target Python version"):
            lockfiles.parse(path)

    def test_old_lock_without_markers_still_works(self, tmp_path):
        path = write(tmp_path, "uv.lock", UV_LOCK)

        parsed = lockfiles.parse(path)

        assert {c.key for c in parsed.components} == {
            "requests",
            "urllib3",
        }

    def test_all_variants_keeps_both_package_versions(self, tmp_path):
            path = write(tmp_path, "uv.lock", UV_LOCK_MARKERS)

            parsed = lockfiles.parse(
                path,
                resolution_mode="all_variants",
            )
            markupsafe = [
                component
                for component in parsed.components
                if component.key == "markupsafe"
            ]
            assert {component.version for component in markupsafe} == {
                "2.1.5",
                "3.0.4",
            }

    def test_all_variants_preserves_resolution_markers(self, tmp_path):
        path = write(tmp_path, "uv.lock", UV_LOCK_MARKERS)

        parsed = lockfiles.parse(
            path,
            resolution_mode="all_variants",
        )

        markupsafe = [
            component
            for component in parsed.components
            if component.key == "markupsafe"
        ]

        markers = {
            component.version: component.resolution_markers
            for component in markupsafe
        }

        assert markers["2.1.5"] == ["python_full_version < '3.9'"]
        assert markers["3.0.4"] == ["python_full_version >= '3.9'"]

    def test_all_variants_preserves_conditional_dependency_markers(
        self, tmp_path
    ):
        path = write(tmp_path, "uv.lock", UV_LOCK_MARKERS)

        parsed = lockfiles.parse(
            path,
            resolution_mode="all_variants",
        )

        jinja = next(
            component
            for component in parsed.components
            if component.key == "jinja2"
        )

        assert len(jinja.dependencies) == 2

        markers = {
            dependency.version: dependency.marker
            for dependency in jinja.dependencies
        }

        assert markers == {
            "2.1.5": "python_full_version < '3.9'",
            "3.0.4": "python_full_version >= '3.9'",
        }
    def test_all_variants_preserves_root_dependencies(self, tmp_path):
        path = write(tmp_path, "uv.lock", UV_LOCK_MARKERS)

        parsed = lockfiles.parse(
            path,
            resolution_mode="all_variants",
        )

        assert [dep.key for dep in parsed.root_dependencies] == ["jinja2"]

    def test_all_variants_mode_is_preserved(self, tmp_path):
        path = write(tmp_path, "uv.lock", UV_LOCK_MARKERS)

        parsed = lockfiles.parse(
            path,
            resolution_mode="all_variants",
        )

        assert parsed.resolution_mode == "all_variants"


class TestUvSourceIdentity:
    def test_registry_source_is_preserved(self):
        source = lockfiles._uv_source_identity(
            {"registry": "https://pypi.org/simple"}
        )

        assert source == "registry:https://pypi.org/simple"

    def test_registry_credentials_and_query_are_removed(self):
        source = lockfiles._uv_source_identity(
            {
                "registry": (
                    "https://user:secret@example.com/simple"
                    "?token=abc#fragment"
                )
            }
        )

        assert source == "registry:https://example.com/simple"
        assert "secret" not in source
        assert "token" not in source
        assert "abc" not in source

    def test_missing_source_returns_none(self):
        assert lockfiles._uv_source_identity(None) is None

    def test_unknown_source_does_not_expose_values(self):
        source = lockfiles._uv_source_identity(
            {"git": "https://user:secret@example.com/repo.git"}
        )

        assert source == "source:git"
        assert "secret" not in source
        assert "example.com" not in source


class TestUvLockAllVariantsBuilder:
    def test_builder_preserves_conditional_variants_without_unconditional_edges(
        self, tmp_path
    ):
        path = write(tmp_path, "uv.lock", UV_LOCK_MARKERS)
        parsed = lockfiles.parse(path, resolution_mode="all_variants")

        sbom = sbom_builder.build(parsed, TARGET)

        # Both resolved versions must remain in the SBOM.
        markupsafe = [
            c for c in sbom.components if c.name.lower() == "markupsafe"
        ]
        assert {c.version for c in markupsafe} == {"2.1.5", "3.0.4"}

        # No unconditional dependency graph may be inferred.
        assert sbom.edges == []
        assert all(
            c.dependency_type is DependencyType.UNKNOWN
            for c in sbom.components
        )
        assert all(c.parent_purls == [] for c in sbom.components)
        assert all(c.depth is None for c in sbom.components)

        # The conditional graph must preserve the two alternatives.
        conditional_pairs = {
            (edge.parent_purl, edge.child_purl)
            for edge in sbom.conditional_edges
        }
        jinja2_purl = "pkg:pypi/jinja2@2.10"

        assert (ROOT, jinja2_purl) in conditional_pairs
        assert (
            jinja2_purl,
            "pkg:pypi/markupsafe@2.1.5",
        ) in conditional_pairs
        assert (
            jinja2_purl,
            "pkg:pypi/markupsafe@3.0.4",
        ) in conditional_pairs

        # Each MarkupSafe alternative must keep its own condition.
        old_edge = next(
            edge for edge in sbom.conditional_edges
            if edge.child_purl == "pkg:pypi/markupsafe@2.1.5"
        )
        new_edge = next(
            edge for edge in sbom.conditional_edges
            if edge.child_purl == "pkg:pypi/markupsafe@3.0.4"
        )

        assert old_edge.dependency_marker == "python_full_version < '3.9'"
        assert new_edge.dependency_marker == "python_full_version >= '3.9'"

        # This mode must remain explicitly partial.
        assert sbom.resolution_mode == "all_variants"
        assert sbom.quality.status is SBOMQuality.PARTIAL
        assert sbom.quality.limitations

class TestComponentVariantIdentity:
    def test_different_versions_have_different_variant_keys(self):
        first = lockfiles.RawComponent(
            name="MarkupSafe",
            version="2.1.5",
            source="registry:https://pypi.org/simple",
        )
        second = lockfiles.RawComponent(
            name="markupsafe",
            version="3.0.4",
            source="registry:https://pypi.org/simple",
        )

        assert first.key == second.key == "markupsafe"
        assert first.variant_key != second.variant_key

    def test_different_sources_have_different_variant_keys(self):
        first = lockfiles.RawComponent(
            name="requests",
            version="2.31.0",
            source="registry:https://pypi.org/simple",
        )
        second = lockfiles.RawComponent(
            name="requests",
            version="2.31.0",
            source="registry:https://custom.example/simple",
        )

        assert first.key == second.key
        assert first.variant_key != second.variant_key

    def test_missing_source_remains_compatible(self):
        component = lockfiles.RawComponent(
            name="requests",
            version="2.31.0",
        )

        assert component.source is None
        assert component.variant_key == ("requests", "2.31.0", None)


class TestAllVariantsAmbiguity:
    def test_ambiguous_dependency_is_not_linked_to_arbitrary_variant(self):
        first = lockfiles.RawComponent(
            name="markupsafe",
            version="2.1.5",
            version_exact=True,
        )
        second = lockfiles.RawComponent(
            name="markupsafe",
            version="3.0.4",
            version_exact=True,
        )

        parsed = lockfiles.ParsedFile(
            path="uv.lock",
            kind="uv.lock",
            components=[first, second],
            has_edges=True,
            root_dependencies=[
                lockfiles.RawDependency(name="markupsafe"),
            ],
            resolution_mode="all_variants",
        )

        sbom = sbom_builder.build(parsed, TARGET)

        assert len(sbom.components) == 2
        assert sbom.conditional_edges == []
        assert sbom.edges == []

        assert any(
            "matches multiple package variants" in limitation
            for limitation in sbom.quality.limitations
        )

    def test_same_purl_with_different_sources_raises_value_error(self):
        first = lockfiles.RawComponent(
            name="requests",
            version="2.31.0",
            source="registry:https://pypi.org/simple",
            version_exact=True,
        )
        second = lockfiles.RawComponent(
            name="requests",
            version="2.31.0",
            source="registry:https://custom.example/simple",
            version_exact=True,
        )

        parsed = lockfiles.ParsedFile(
            path="uv.lock",
            kind="uv.lock",
            components=[first, second],
            has_edges=True,
            resolution_mode="all_variants",
        )

        with pytest.raises(
            ValueError,
            match="Distinct package variants map to the same PURL",
        ):
            sbom_builder.build(parsed, TARGET)

    def test_conflicting_records_for_same_variant_raise_value_error(self):
        first = lockfiles.RawComponent(
            name="requests",
            version="2.31.0",
            source="registry:https://pypi.org/simple",
            version_exact=True,
        )
        second = lockfiles.RawComponent(
            name="requests",
            version="2.31.0",
            source="registry:https://pypi.org/simple",
            version_exact=False,
        )

        parsed = lockfiles.ParsedFile(
            path="uv.lock",
            kind="uv.lock",
            components=[first, second],
            has_edges=True,
            resolution_mode="all_variants",
        )

        with pytest.raises(
            ValueError,
            match="Conflicting records found for the same package variant",
        ):
            sbom_builder.build(parsed, TARGET)

    def test_ambiguous_transitive_dependency_is_not_linked(self):
        parent = lockfiles.RawComponent(
            name="jinja2",
            version="3.1.0",
            version_exact=True,
            dependencies=[
                lockfiles.RawDependency(name="markupsafe"),
            ],
        )
        first = lockfiles.RawComponent(
            name="markupsafe",
            version="2.1.5",
            version_exact=True,
        )
        second = lockfiles.RawComponent(
            name="markupsafe",
            version="3.0.4",
            version_exact=True,
        )

        parsed = lockfiles.ParsedFile(
            path="uv.lock",
            kind="uv.lock",
            components=[parent, first, second],
            has_edges=True,
            root_dependencies=[
                lockfiles.RawDependency(
                    name="jinja2",
                    version="3.1.0",
                ),
            ],
            resolution_mode="all_variants",
        )

        sbom = sbom_builder.build(parsed, TARGET)

        jinja2_purl = "pkg:pypi/jinja2@3.1.0"

        # The root-to-parent relationship is unambiguous.
        assert any(
            edge.parent_purl == ROOT
            and edge.child_purl == jinja2_purl
            for edge in sbom.conditional_edges
        )

        # The parent's dependency must not select an arbitrary version.
        assert not any(
            edge.parent_purl == jinja2_purl
            for edge in sbom.conditional_edges
        )

        assert any(
            "matches multiple package variants" in limitation
            and "'jinja2'" in limitation
            for limitation in sbom.quality.limitations
        )

    def test_unresolved_transitive_dependency_is_not_linked(self):
        parent = lockfiles.RawComponent(
            name="jinja2",
            version="3.1.0",
            version_exact=True,
            dependencies=[
                lockfiles.RawDependency(name="missing-package"),
            ],
        )

        parsed = lockfiles.ParsedFile(
            path="uv.lock",
            kind="uv.lock",
            components=[parent],
            has_edges=True,
            root_dependencies=[
                lockfiles.RawDependency(
                    name="jinja2",
                    version="3.1.0",
                ),
            ],
            resolution_mode="all_variants",
        )

        sbom = sbom_builder.build(parsed, TARGET)

        jinja2_purl = "pkg:pypi/jinja2@3.1.0"

        # The root-to-parent relationship remains available.
        assert any(
            edge.parent_purl == ROOT
            and edge.child_purl == jinja2_purl
            for edge in sbom.conditional_edges
        )

        # No edge should be created for the missing package.
        assert not any(
            edge.parent_purl == jinja2_purl
            for edge in sbom.conditional_edges
        )

        assert any(
            "could not be matched to a resolved package variant"
            in limitation
            and "'jinja2'" in limitation
            for limitation in sbom.quality.limitations
        )
