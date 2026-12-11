"""Reading dependency files into a plain inventory.

Four formats, by decreasing quality of what they tell us:

| File              | Versions | Transitive graph |
|-------------------|----------|------------------|
| `uv.lock`         | exact    | yes, with edges  |
| `poetry.lock`     | exact    | yes, with edges  |
| `requirements.txt`| exact only when pinned with `==` | no |
| `pyproject.toml`  | declared constraints, not resolved | no |

Rules that never bend:

- a version that is **not pinned** is `None` and `version_exact=False`; a constraint
  such as `>=2.0` is not a version, and guessing one would create a false negative;
- a file that lists no dependency relation produces **no edge**, so the SBOM says the
  graph is unknown instead of pretending everything is direct;
- the project's own package is not a component of its own SBOM.

Nothing here is executed: the files are read as text and parsed, never imported, and
no resolver is run.
"""
from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Iterable, Optional

from agenticsbom.runtime.inventory import ParsedFile, RawComponent, canonical

#: Priority order used when several files are present. Lower rank wins.
FILE_PRIORITY: tuple[tuple[str, int], ...] = (
    ("uv.lock", 1),
    ("poetry.lock", 1),
    ("requirements.txt", 2),
    ("pyproject.toml", 3),
)

_PINNED = re.compile(r"^\s*([A-Za-z0-9._-]+)\s*(\[[^\]]*\])?\s*==\s*([^\s;#]+)")
_LOOSE = re.compile(r"^\s*([A-Za-z0-9._-]+)\s*(\[[^\]]*\])?\s*([<>!~=].*)?$")
_SKIP_LINE = re.compile(r"^\s*(#|-r|--|-e|\.|/|git\+|https?://)")


# ------------------------------------------------------------------ discovery
def detect_files(root: Path) -> list[tuple[Path, int]]:
    """Dependency files at the root of the project, with their priority rank."""
    found = []
    for name, rank in FILE_PRIORITY:
        candidate = root / name
        if candidate.is_file():
            found.append((candidate, rank))
    return found


def best_file(root: Path) -> Optional[Path]:
    """The file the code chooses on its own. A tie is broken by the declared order."""
    found = detect_files(root)
    return min(found, key=lambda item: (item[1], item[0].name))[0] if found else None


# -------------------------------------------------------------------- parsing
def parse(path: Path) -> ParsedFile:
    name = path.name.lower()
    text = path.read_text(encoding="utf-8-sig")
    if name == "uv.lock":
        return _parse_uv(path, text)
    if name == "poetry.lock":
        return _parse_poetry(path, text)
    if name == "requirements.txt":
        return _parse_requirements(path, text)
    if name == "pyproject.toml":
        return _parse_pyproject(path, text)
    raise ValueError(f"unsupported dependency file: {path.name}")


def _parse_uv(path: Path, text: str) -> ParsedFile:
    data = tomllib.loads(text)
    packages = data.get("package") or []
    roots = {canonical(p.get("name", "")) for p in packages
             if isinstance(p.get("source"), dict)
             and ("virtual" in p["source"] or "editable" in p["source"])}
    direct: set[str] = set()
    for package in packages:
        if canonical(package.get("name", "")) in roots:
            direct |= {canonical(d.get("name", ""))
                       for d in package.get("dependencies") or []}
            metadata = package.get("metadata") or {}
            direct |= {canonical(d.get("name", ""))
                       for d in metadata.get("requires-dist") or []}

    components = []
    for package in packages:
        key = canonical(package.get("name", ""))
        if not key or key in roots:
            continue
        components.append(RawComponent(
            name=package.get("name", ""),
            version=package.get("version"),
            version_exact=bool(package.get("version")),
            direct=key in direct,
            dependencies=[canonical(d.get("name", ""))
                          for d in package.get("dependencies") or []],
        ))
    return ParsedFile(path=str(path), kind="uv.lock", components=components, has_edges=True)


def _parse_poetry(path: Path, text: str) -> ParsedFile:
    data = tomllib.loads(text)
    components = []
    for package in data.get("package") or []:
        name = package.get("name", "")
        if not name:
            continue
        dependencies = package.get("dependencies") or {}
        components.append(RawComponent(
            name=name,
            version=package.get("version"),
            version_exact=bool(package.get("version")),
            dependencies=[canonical(dep) for dep in dependencies],
        ))
    parsed = ParsedFile(path=str(path), kind="poetry.lock", components=components,
                        has_edges=True)
    parsed.limitations.append(
        "poetry.lock does not say which dependencies are direct; "
        "pyproject.toml is needed for that")
    return parsed


def _parse_requirements(path: Path, text: str) -> ParsedFile:
    components, limitations = [], []
    for line in text.splitlines():
        if not line.strip() or _SKIP_LINE.match(line):
            continue
        pinned = _PINNED.match(line)
        if pinned:
            components.append(RawComponent(name=pinned.group(1), version=pinned.group(3),
                                           version_exact=True, direct=True))
            continue
        loose = _LOOSE.match(line.split("#")[0])
        if loose and loose.group(1):
            components.append(RawComponent(name=loose.group(1), direct=True))
            limitations.append(f"{loose.group(1)}: version not pinned, left unknown")
    parsed = ParsedFile(path=str(path), kind="requirements.txt", components=components,
                        has_edges=False)
    parsed.limitations = limitations + [
        "requirements.txt lists no transitive dependency: the graph is incomplete"]
    return parsed


def _parse_pyproject(path: Path, text: str) -> ParsedFile:
    data = tomllib.loads(text)
    declared: list[str] = list((data.get("project") or {}).get("dependencies") or [])
    poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    declared += [name for name in poetry if canonical(name) != "python"]

    components = []
    for entry in declared:
        pinned = _PINNED.match(entry)
        if pinned:
            components.append(RawComponent(name=pinned.group(1), version=pinned.group(3),
                                           version_exact=True, direct=True))
            continue
        loose = _LOOSE.match(entry)
        if loose and loose.group(1):
            components.append(RawComponent(name=loose.group(1), direct=True))
    parsed = ParsedFile(path=str(path), kind="pyproject.toml", components=components,
                        has_edges=False)
    parsed.limitations = [
        "pyproject.toml declares constraints, not resolved versions",
        "no transitive dependency is known without a lockfile"]
    return parsed


def installed_versions(components: Iterable[RawComponent]) -> dict[str, str]:
    """Map used to query OSV: only the packages whose version we actually know."""
    return {component.key: component.version
            for component in components if component.version}


__all__ = ["FILE_PRIORITY", "detect_files", "best_file", "parse",
           "installed_versions"]
