"""Architecture rules, enforced by reading the source (AST). Nothing is imported or run.

Rules apply only to packages that exist, so the test stays green while the project grows,
but a NEW top-level package must be declared in LAYERS first (it fails otherwise).
See docs/step10_project_structure.md.
"""
import ast
from dataclasses import dataclass, field
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src" / "agenticsbom"

# unit (first path component under agenticsbom, without .py) -> units it may import
LAYERS: dict[str, set[str]] = {
    "schemas": set(),
    "runtime": {"schemas"},
    "config": set(),
    "security": {"config"},
    "services": {"schemas", "runtime", "security"},
    "insights": {"schemas", "runtime"},
    "tools": {"schemas", "runtime", "security", "services", "config"},
    "agents": {"schemas", "runtime", "security", "services", "tools", "config"},
    "orchestration": {"schemas", "runtime", "security", "services", "tools", "agents", "config"},
    "storage": {"schemas", "runtime", "config"},
    "worker": {"schemas", "runtime", "security", "services", "tools", "orchestration", "storage",
               "reporting", "config"},
    "reporting": {"schemas", "runtime", "security", "services", "insights", "storage", "config"},
    "dashboard": {"schemas", "runtime", "security", "insights", "storage", "worker", "config"},
    "cli": {"schemas", "runtime", "security", "services", "tools", "orchestration", "storage",
            "reporting", "worker", "config"},
}

# third-party or stdlib module prefix -> path prefixes (relative to agenticsbom/) allowed to import it
ONLY_IN: dict[str, tuple[str, ...]] = {
    "subprocess": ("tools/runner.py", "worker/service.py"),
    "httpx": ("tools/http.py",),
    "requests": ("tools/http.py",),
    "urllib.request": ("tools/http.py",),
    "socket": ("tools/http.py",),
    "langgraph": ("orchestration/",),
    "streamlit": ("dashboard/",),
    "plotly": ("dashboard/",),
    "reportlab": ("reporting/",),
    "sqlalchemy": ("storage/",),
    "openai": ("tools/llm/",), "anthropic": ("tools/llm/",), "groq": ("tools/llm/",),
    "ollama": ("tools/llm/",), "google.generativeai": ("tools/llm/",), "google.genai": ("tools/llm/",),
}
BANNED_EVERYWHERE = {"pickle", "marshal"}

# (importing unit, imported unit) -> the only module prefixes allowed for that pair
PAIR_ONLY: dict[tuple[str, str], tuple[str, ...]] = {
    ("dashboard", "worker"): ("agenticsbom.worker.service",),
}
# the only files allowed to read environment variables (secrets enter the program there)
ENV_READERS = ("config.py", "tools/runner.py")

# (file relative to agenticsbom/, imported module) -> reason. Each entry must still be used.
KNOWN_EXCEPTIONS: dict[tuple[str, str], str] = {
    ("schemas.py", "agenticsbom.services.version_matcher"):
        "RemediationItem checks PEP 440 update_type coherence; lazy import inside a validator",
}


@dataclass
class Report:
    violations: list[str] = field(default_factory=list)
    used_exceptions: set[tuple[str, str]] = field(default_factory=set)


def _matches(module: str, prefix: str) -> bool:
    return module == prefix or module.startswith(prefix + ".")


def _imports(tree: ast.AST, module: str, is_package: bool) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = module.split(".")
                if not is_package:
                    base = base[:-1]
                base = base[: len(base) - (node.level - 1)]
                mod = ".".join(base + ([node.module] if node.module else []))
            else:
                mod = node.module or ""
            found.add(mod)
            if mod == "agenticsbom":  # `from agenticsbom import schemas`
                found.update(f"agenticsbom.{a.name}" for a in node.names)
    return found


def _unit_of(module: str) -> str | None:
    parts = module.split(".")
    return parts[1] if parts[0] == "agenticsbom" and len(parts) > 1 else None


def analyze(root: Path) -> Report:
    """root = the `agenticsbom` package directory."""
    report = Report()
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        parts = list(path.relative_to(root.parent).with_suffix("").parts)
        is_package = parts[-1] == "__init__"
        if is_package:
            parts = parts[:-1]
        module = ".".join(parts)
        unit = _unit_of(module)
        if unit is None:
            continue
        if unit not in LAYERS:
            report.violations.append(f"{rel}: unknown unit '{unit}', declare it in LAYERS first")
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))

        for mod in sorted(_imports(tree, module, is_package)):
            exc = (rel, mod)
            if exc in KNOWN_EXCEPTIONS:
                report.used_exceptions.add(exc)
                continue
            target = _unit_of(mod)
            if target and target != unit and target not in LAYERS.get(unit, set()):
                report.violations.append(f"{rel}: layer '{unit}' must not import '{target}' ({mod})")
            elif target and (unit, target) in PAIR_ONLY and not any(
                    _matches(mod, m) for m in PAIR_ONLY[(unit, target)]):
                report.violations.append(
                    f"{rel}: '{unit}' may only import {list(PAIR_ONLY[(unit, target)])} from '{target}' ({mod})")
            for prefix, allowed in ONLY_IN.items():
                if _matches(mod, prefix) and not any(rel == a or rel.startswith(a) for a in allowed):
                    report.violations.append(f"{rel}: '{prefix}' is only allowed in {list(allowed)}")
            for banned in BANNED_EVERYWHERE:
                if _matches(mod, banned):
                    report.violations.append(f"{rel}: '{banned}' is banned in this project")

        for node in ast.walk(tree):
            if (isinstance(node, ast.Attribute) and node.attr == "environ"
                    and isinstance(node.value, ast.Name) and node.value.id == "os"
                    and rel not in ENV_READERS):
                report.violations.append(f"{rel}:{node.lineno}: environment is read only in {list(ENV_READERS)}")
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else ""
            if name in ("eval", "exec"):
                report.violations.append(f"{rel}:{node.lineno}: {name}() is forbidden")
            if name in ("system", "popen") and isinstance(fn, ast.Attribute):
                report.violations.append(f"{rel}:{node.lineno}: os.{name}() is forbidden")
            if name == "getenv" and rel not in ENV_READERS:
                report.violations.append(f"{rel}:{node.lineno}: environment is read only in {list(ENV_READERS)}")
            if name == "extractall" and rel != "security/archive.py":
                report.violations.append(f"{rel}:{node.lineno}: archive extraction only in security/archive.py")
            if name == "Paragraph" and rel != "reporting/primitives.py":
                report.violations.append(f"{rel}:{node.lineno}: Paragraph() only in reporting/primitives.py")
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    report.violations.append(f"{rel}:{node.lineno}: shell=True is forbidden")
                if kw.arg == "unsafe_allow_html" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    report.violations.append(f"{rel}:{node.lineno}: unsafe_allow_html=True is forbidden")
    return report


# ------------------------------------------------------------------ the real tree
def test_real_tree_respects_the_architecture():
    assert analyze(SRC).violations == []


def test_no_invisible_character_in_our_own_sources():
    """Trojan source: a file holding U+202E or a NUL can show a reviewer something
    different from what Python runs. `security/untrusted.py` removes them from the
    data we read; this test keeps them out of the code we write. Invisible characters
    must be written as escape sequences (\\u202e), never pasted."""
    import unicodedata

    root = SRC.parents[1]
    found = []
    for path in sorted(list(SRC.rglob("*.py")) + list((root / "tests").rglob("*.py"))):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for char in line:
                if unicodedata.category(char) in ("Cc", "Cf", "Cs", "Co"):
                    rel = path.relative_to(root).as_posix()
                    found.append(f"{rel}:{number}: U+{ord(char):04X}")
    assert found == [], f"invisible character(s) in the source: {found}"


def test_known_exceptions_are_still_used():
    unused = set(KNOWN_EXCEPTIONS) - analyze(SRC).used_exceptions
    assert not unused, f"stale exception(s), remove them: {unused}"


def test_layers_form_a_dag():
    state: dict[str, int] = {}

    def visit(u: str, trail: list[str]):
        assert state.get(u) != 1, f"cycle in LAYERS: {' -> '.join(trail + [u])}"
        if state.get(u) == 2:
            return
        state[u] = 1
        for v in LAYERS[u]:
            visit(v, trail + [u])
        state[u] = 2

    for unit in LAYERS:
        visit(unit, [])


def test_every_allowed_target_is_a_declared_unit():
    for unit, targets in LAYERS.items():
        assert targets <= set(LAYERS), f"{unit} allows undeclared units: {targets - set(LAYERS)}"


# --------------------------------------------- the rules must bite (synthetic bad trees)
def _tree(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "agenticsbom"
    for rel, code in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(code, encoding="utf-8")
    return root


def _violations(tmp_path, files):
    return analyze(_tree(tmp_path, files)).violations


@pytest.mark.parametrize("files,expected", [
    ({"schemas.py": "import agenticsbom.tools.http"}, "layer 'schemas' must not import 'tools'"),
    ({"dashboard/p.py": "from agenticsbom.agents import a1"}, "layer 'dashboard' must not import 'agents'"),
    ({"tools/x.py": "from ..agents import a1"}, "layer 'tools' must not import 'agents'"),
    ({"tools/x.py": "from agenticsbom import orchestration"}, "layer 'tools' must not import 'orchestration'"),
    ({"newpkg/x.py": "x = 1"}, "unknown unit 'newpkg'"),
    ({"services/a.py": "import subprocess"}, "'subprocess' is only allowed"),
    ({"tools/foo.py": "import httpx"}, "'httpx' is only allowed"),
    ({"dashboard/p.py": "import langgraph"}, "'langgraph' is only allowed"),
    ({"dashboard/p.py": "from openai import OpenAI"}, "'openai' is only allowed"),
    ({"tools/foo.py": "import anthropic"}, "'anthropic' is only allowed"),
    ({"services/a.py": "import pickle"}, "'pickle' is banned"),
    ({"services/a.py": "eval('1')"}, "eval() is forbidden"),
    ({"tools/x.py": "import os\nos.system('ls')"}, "os.system() is forbidden"),
    ({"tools/runner.py": "import subprocess\nsubprocess.run('x', shell=True)"}, "shell=True is forbidden"),
    ({"dashboard/p.py": "import streamlit as st\nst.markdown('x', unsafe_allow_html=True)"}, "unsafe_allow_html=True"),
    ({"tools/x.py": "z.extractall('d')"}, "archive extraction only in security/archive.py"),
    ({"reporting/x.py": "Paragraph('x')"}, "Paragraph() only in reporting/primitives.py"),
    ({"dashboard/p.py": "from agenticsbom.worker import graph"}, "may only import"),
    ({"dashboard/p.py": "import agenticsbom.worker.__main__"}, "may only import"),
    ({"agents/a1.py": "import os\nkey = os.environ['K']"}, "environment is read only"),
    ({"tools/llm/c.py": "import os\nkey = os.getenv('K')"}, "environment is read only"),
    ({"agents/a5.py": "from agenticsbom.reporting import export"}, "layer 'agents' must not import 'reporting'"),
    ({"agents/a2.py": "from agenticsbom.storage import repositories"}, "layer 'agents' must not import 'storage'"),
])
def test_rule_detects_violation(tmp_path, files, expected):
    assert any(expected in v for v in _violations(tmp_path, files)), _violations(tmp_path, files)


@pytest.mark.parametrize("files", [
    {"tools/llm/client.py": "import openai"},
    {"tools/http.py": "import httpx"},
    {"tools/runner.py": "import subprocess\nsubprocess.run(['syft', '--version'])"},
    {"worker/service.py": "import subprocess"},
    {"orchestration/graph.py": "import langgraph\nfrom agenticsbom.agents import a1"},
    {"dashboard/p.py": "import streamlit\nfrom agenticsbom.insights import kpi"},
    {"reporting/primitives.py": "from reportlab.platypus import Paragraph\nParagraph('x')"},
    {"security/archive.py": "z.extractall('d')"},
    {"storage/db.py": "import sqlalchemy"},
    {"services/a.py": "from agenticsbom.schemas import Vulnerability"},
    {"dashboard/p.py": "from agenticsbom.worker.service import ScanService"},
    {"config.py": "import os\nx = os.environ.get('K')"},
    {"tools/runner.py": "import os, subprocess\nenv = dict(os.environ)"},
    {"worker/wiring.py": "from agenticsbom.reporting import export\nfrom agenticsbom.tools import http\nfrom agenticsbom.storage import repositories"},
    {"tools/x.py": "from agenticsbom.services import version_matcher"},
])
def test_legitimate_code_is_not_flagged(tmp_path, files):
    assert _violations(tmp_path, files) == []


def test_dashboard_cannot_reach_llm_or_tools_even_indirectly_declared(tmp_path):
    bad = _violations(tmp_path, {"dashboard/p.py": "from agenticsbom.tools.llm import client"})
    assert any("must not import 'tools'" in v for v in bad)
