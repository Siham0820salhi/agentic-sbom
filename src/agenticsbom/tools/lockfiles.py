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
from urllib.parse import urlsplit

from packaging.markers import Marker, default_environment
from agenticsbom.runtime.inventory import (
    ParsedFile,
    RawComponent,
    RawDependency,
    canonical,
)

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

def _uv_source_identity(source: object) -> Optional[str]:
    """Build a stable, non-secret identity for a uv package source."""
    if not isinstance(source, dict) or not source:
        return None

    registry = source.get("registry")
    if isinstance(registry, str):
        parsed = urlsplit(registry)

        if not parsed.scheme or not parsed.hostname:
            return "registry:unknown"

        host = parsed.hostname.lower()

        # Keep the port when explicitly provided.
        try:
            port = parsed.port
        except ValueError:
            port = None

        if ":" in host and not host.startswith("["):
            host = f"[{host}]"

        authority = f"{host}:{port}" if port is not None else host
        path = parsed.path.rstrip("/")

        # Credentials, query parameters and fragments are deliberately omitted.
        return f"registry:{parsed.scheme.lower()}://{authority}{path}"

    # Other source types are outside the current corpus.
    # Preserve their type without exposing potentially sensitive values.
    source_type = sorted(str(key) for key in source)[0]
    return f"source:{source_type}"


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
def parse(
    path: Path,
    *,
    python_version: Optional[str] = None,
    resolution_mode: str = "selected",
) -> ParsedFile:
    name = path.name.lower()
    text = path.read_text(encoding="utf-8-sig")

    if name == "uv.lock":
        return _parse_uv(path, text, python_version=python_version, resolution_mode=resolution_mode,)
    if name == "poetry.lock":
        return _parse_poetry(path, text)
    if name == "requirements.txt":
        return _parse_requirements(path, text)
    if name == "pyproject.toml":
        return _parse_pyproject(path, text)

    raise ValueError(f"unsupported dependency file: {path.name}")

def _uv_marker_environment(python_version: str) -> dict[str, str]:
    """Build the PEP 508 marker environment for the target Python version."""
    environment = default_environment()

    parts = python_version.split(".")
    environment["python_version"] = ".".join(parts[:2])
    environment["python_full_version"] = (
        python_version if len(parts) == 3 else f"{python_version}.0"
    )

    return environment


def _uv_marker_matches(
    expression: str,
    environment: dict[str, str],
) -> bool:
    """Evaluate a PEP 508 environment marker."""
    try:
        return Marker(expression).evaluate(environment=environment)
    except Exception as exc:
        raise ValueError(
            f"invalid environment marker in uv.lock: {expression!r}"
        ) from exc
def _parse_uv(
    path: Path,
    text: str,
    *,
    python_version: Optional[str] = None,
    resolution_mode: str = "selected",
) -> ParsedFile:
    data = tomllib.loads(text)
    packages = data.get("package") or []

    if resolution_mode not in {"selected", "all_variants"}:
        raise ValueError(
            f"unsupported resolution mode: {resolution_mode}")

    # Detect conditional resolutions and dependency markers.
    has_markers = bool(data.get("resolution-markers"))

    for package in packages:
        if package.get("resolution-markers"):
            has_markers = True

        if any(dep.get("marker") for dep in package.get("dependencies") or []):
            has_markers = True

        metadata = package.get("metadata") or {}
        if any(
            isinstance(dep, dict) and dep.get("marker")
            for dep in metadata.get("requires-dist") or []
        ):
            has_markers = True

    # Never select an environment-specific resolution arbitrarily.
    if (
        has_markers
        and python_version is None
        and resolution_mode == "selected"
        ):
        raise ValueError(
            "uv.lock contains environment-specific markers. "
            "Specify the target Python version with --python-version."
        )

    environment = (
        _uv_marker_environment(python_version)
        if python_version is not None
        else None
    )

    def marker_applies(expression: Optional[str]) -> bool:
        if not expression:
            return True
        if environment is None:
            return True
        return _uv_marker_matches(expression, environment)

    def package_applies(package: dict) -> bool:
        markers = package.get("resolution-markers") or []
        return not markers or any(marker_applies(m) for m in markers)

    def dependency_applies(dependency: dict) -> bool:
        return marker_applies(dependency.get("marker"))

    # Check the top-level resolution partitions.
    resolution_markers = data.get("resolution-markers") or []
    if resolution_markers and environment is not None:
        if not any(marker_applies(m) for m in resolution_markers):
            raise ValueError(
                f"Python {python_version} does not match any "
                "resolution partition in uv.lock."
            )

    # Keep only packages applicable to the requested environment.
    selected_packages = (
        packages
        if resolution_mode == "all_variants"
        else [
            package for package in packages
            if package_applies(package)
        ]
    )

    roots = {
        canonical(p.get("name", ""))
        for p in selected_packages
        if isinstance(p.get("source"), dict)
        and ("virtual" in p["source"] or "editable" in p["source"])
    }

    direct: set[str] = set()
    root_dependencies: list[RawDependency] = []

    for package in selected_packages:
        if canonical(package.get("name", "")) not in roots:
            continue

        root_declarations = list(package.get("dependencies") or [])

        metadata = package.get("metadata") or {}
        root_declarations.extend(
            dep
            for dep in metadata.get("requires-dist") or []
            if isinstance(dep, dict)
        )

        for dep in root_declarations:
            name = dep.get("name")
            if not name:
                continue

        if resolution_mode == "selected" and not dependency_applies(dep):
            continue

        direct.add(canonical(name))

        root_dependencies.append(
            RawDependency(
                name=name,
                version=dep.get("version"),
                source=_uv_source_identity(dep.get("source")),
                marker=dep.get("marker"),
                specifier=dep.get("specifier"),
            )
        )

        direct |= {
            canonical(dep.get("name", ""))
            for dep in package.get("dependencies") or []
            if dependency_applies(dep)
        }
        metadata = package.get("metadata") or {}
        direct |= {
            canonical(dep.get("name", ""))
            for dep in metadata.get("requires-dist") or []
            if isinstance(dep, dict) and dependency_applies(dep)
        }

    components = []

    for package in selected_packages:
        key = canonical(package.get("name", ""))
        if not key or key in roots:
            continue

        dependencies = [
            RawDependency(
                name=dep.get("name", ""),
                version=dep.get("version"),
                source=_uv_source_identity(dep.get("source")),
                marker=dep.get("marker"),
                specifier=dep.get("specifier"),
            )
            for dep in package.get("dependencies") or []
            if dependency_applies(dep) and dep.get("name")
        ]

        components.append(
            RawComponent(
                name=package.get("name", ""),
                version=package.get("version"),
                source=_uv_source_identity(package.get("source")),
                version_exact=bool(package.get("version")),
                direct=key in direct,
                dependencies=dependencies,
                resolution_markers=list(
                    package.get("resolution-markers") or []
                ),
            )
        )

    return ParsedFile(
        path=str(path),
        kind="uv.lock",
        components=components,
        has_edges=True,
        resolution_markers=list(resolution_markers),
        root_dependencies=root_dependencies,
        resolution_mode=resolution_mode,
    )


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
            dependencies=[
                RawDependency(name=dep)
                for dep in dependencies
            ],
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
