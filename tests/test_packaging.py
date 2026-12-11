"""Packaging and tooling tests (task E0-06).

These check the promises the repository makes to someone who clones it: the test
markers exist, the prompts ship with the package, the PowerShell scripts are readable
by Windows PowerShell, and the README does not point at files that do not exist.
"""
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
SCRIPTS = sorted((ROOT / "scripts").glob("*.ps1"))


class TestPyproject:
    def test_minimum_python_matches_the_documented_one(self):
        assert PYPROJECT["project"]["requires-python"] == ">=3.11"

    def test_the_interpreter_running_the_tests_satisfies_it(self):
        assert sys.version_info >= (3, 11)

    def test_readme_is_declared(self):
        assert PYPROJECT["project"]["readme"] == "README.md"
        assert (ROOT / "README.md").is_file()

    @pytest.mark.parametrize("marker", ["live", "slow"])
    def test_markers_are_registered(self, marker):
        """An unregistered marker only produces a warning, so a typo would go unseen."""
        declared = PYPROJECT["tool"]["pytest"]["ini_options"]["markers"]
        assert any(entry.startswith(marker + ":") for entry in declared)

    def test_live_tests_are_excluded_by_default(self):
        """A test that hits the real network must never run by accident."""
        assert "not live" in PYPROJECT["tool"]["pytest"]["ini_options"]["addopts"]

    def test_prompts_ship_with_the_package(self):
        assert PYPROJECT["tool"]["setuptools"]["package-data"]["agenticsbom"] == ["prompts/*.md"]

    def test_the_five_prompts_exist(self):
        prompts = sorted(p.name for p in (ROOT / "src/agenticsbom/prompts").glob("*.md"))
        assert len(prompts) == 5 and all(p.startswith(("a1", "a2", "a3", "a4", "a5"))
                                         for p in prompts)

    def test_pinned_versions_match_what_is_installed(self):
        """The project rule: an extra carries the version actually tested on Windows.
        If someone upgrades a library without updating the pin, this fails."""
        import importlib.metadata as metadata

        for spec in PYPROJECT["project"]["optional-dependencies"]["orchestration"]:
            name, separator, version = spec.partition("==")
            assert separator, f"{name} must be pinned with =="
            assert metadata.version(name) == version, (
                f"{name}: installed {metadata.version(name)}, pinned {version}"
            )

    def test_the_dev_extra_installs_what_the_tests_need(self):
        dev = PYPROJECT["project"]["optional-dependencies"]["dev"]
        assert any("orchestration" in entry for entry in dev)

    def test_no_console_entry_point_before_the_cli_exists(self):
        """Declaring `agenticsbom scan` before cli.py would make the project look more
        advanced than it is."""
        has_cli = (ROOT / "src/agenticsbom/cli.py").is_file()
        declared = "scripts" in PYPROJECT["project"]
        assert declared == has_cli


class TestPowerShellScripts:
    def test_scripts_exist(self):
        assert {p.name for p in SCRIPTS} >= {
            "setup.ps1", "run_tests.ps1", "run_scan.ps1", "run_dashboard.ps1"}

    @pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
    def test_script_starts_with_a_utf8_bom(self, script):
        """Windows PowerShell 5.1 reads a .ps1 without BOM as ANSI, which turns every
        accented character into mojibake in the output. The BOM is required here."""
        assert script.read_bytes().startswith(b"\xef\xbb\xbf"), (
            f"{script.name} must be saved as UTF-8 with BOM"
        )

    @pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
    def test_script_is_valid_utf8(self, script):
        script.read_text(encoding="utf-8-sig")

    @pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
    def test_script_documents_its_usage(self, script):
        head = script.read_text(encoding="utf-8-sig").splitlines()[:12]
        assert any(line.lstrip("# ").startswith(("Usage", "Lancera", "Installe"))
                   for line in head), f"{script.name} should say what it does"


class TestReadme:
    README = (ROOT / "README.md").read_text(encoding="utf-8")

    @pytest.mark.parametrize("name", [
        "FEATURES.md", "docs/step11_backlog.md", "docs/step10_project_structure.md",
        "docs/prompt_maitre.md", "scripts/setup.ps1", "scripts/run_tests.ps1",
    ])
    def test_every_file_the_readme_names_exists(self, name):
        assert name in self.README.replace("\\", "/")
        assert (ROOT / name).exists()

    def test_readme_states_what_is_not_implemented(self):
        """Honesty rule: a reader must not believe the coverage is complete."""
        assert "Ce qui n'existe pas" in self.README
        assert "limitations.md" in self.README

    def test_readme_does_not_claim_reachable(self):
        """Package-level analysis never produces REACHABLE; the README must say so."""
        assert "`REACHABLE` n'est jamais produit" in self.README

    def test_readme_says_deprioritising_is_not_dismissing(self):
        assert "Déprioriser n'est pas écarter" in self.README

    def test_readme_does_not_promise_an_api_key(self):
        assert "Aucune clé d'API n'est nécessaire" in self.README
