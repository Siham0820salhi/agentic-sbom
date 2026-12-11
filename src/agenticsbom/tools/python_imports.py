"""What the analysed project actually imports, read from its source with AST.

**The code of the analysed project is never executed nor imported.** Each file is
parsed as text; a file that does not compile is reported, not run.

The hard part is not the parsing, it is the **name mapping**: a distribution is
installed under one name and imported under another. `PyYAML` is imported as `yaml`,
`Pillow` as `PIL`, `beautifulsoup4` as `bs4`. Three levels, from most to least sure:

1. a maintained alias table, for the well-known mismatches;
2. the usual convention, `-` and `.` becoming `_`, marked as a **convention** and not
   as a fact, because it is right most of the time and not always;
3. otherwise nothing, and the reachability stays `UNKNOWN`.

A name obtained by convention is carried as such, so the finding can state it as a
limitation instead of presenting a guess as evidence.
"""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Iterable

from agenticsbom.runtime.inventory import ImportScan, ImportSite

#: Directories never walked: they hold other projects' code, not the project's own.
SKIPPED_DIRECTORIES = frozenset({
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules", "site-packages",
    "build", "dist", ".tox", ".mypy_cache", ".pytest_cache", ".eggs",
})


def _modules_of(tree: ast.AST) -> Iterable[str]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name, node.lineno
        elif isinstance(node, ast.ImportFrom):
            if node.level:      # relative import: inside the project, not a dependency
                continue
            if node.module:
                yield node.module, node.lineno


def scan_imports(root: Path, *, max_files: int = 5000) -> ImportScan:
    """Walk the project's own Python files and collect their imports."""
    scan = ImportScan()
    for path in sorted(root.rglob("*.py")):
        if any(part in SKIPPED_DIRECTORIES for part in path.parts):
            continue
        if scan.files_scanned >= max_files:
            scan.unreadable.append(f"stopped after {max_files} files")
            break
        try:
            source = path.read_text(encoding="utf-8-sig")
            tree = ast.parse(source)
        except (OSError, SyntaxError, ValueError) as exc:
            scan.unreadable.append(f"{path.name}: {type(exc).__name__}")
            continue
        scan.files_scanned += 1
        relative = path.relative_to(root).as_posix()
        for module, line in _modules_of(tree):
            scan.sites.append(ImportSite(module=module, file=relative, line=line))
    return scan


__all__ = ["SKIPPED_DIRECTORIES", "scan_imports"]
