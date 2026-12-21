"""Plain structures exchanged between the tools that read files and the pure services.

They live in `runtime` because both sides need them and neither may depend on the
other: `services` is forbidden from importing `tools` (architecture rule), and these
are data, not adapters. No I/O happens here.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional


def canonical(name: str) -> str:
    """PEP 503 normalisation: runs of `-`, `_` and `.` become a single dash.

    They are normalised, not removed: `py_yaml` is a different project from `pyyaml`.
    Lives here rather than in `services` because `runtime` may not import upwards.
    """
    return re.sub(r"[-_.]+", "-", (name or "").strip()).lower()


@dataclass(frozen=True)
class RawDependency:
    """One dependency reference declared by a package."""
    name: str
    version: Optional[str] = None
    source: Optional[str] = None
    marker: Optional[str] = None
    specifier: Optional[str] = None

    @property
    def key(self) -> str:
        return canonical(self.name)

    @property
    def variant_key(self) -> tuple[str, Optional[str], Optional[str]]:
        return (self.key, self.version, self.source)


@dataclass
class RawComponent:
    """One dependency as a file declared it, before any contract is built."""
    name: str
    version: Optional[str] = None
    source: Optional[str] = None
    version_exact: bool = False
    direct: bool = False
    dependencies: list[RawDependency] = field(default_factory=list)
    resolution_markers: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        """Logical package identity, independent of version and source."""
        return canonical(self.name)

    @property
    def variant_key(self) -> tuple[str, Optional[str], Optional[str]]:
        """Identity of one precise package variant."""
        return (self.key, self.version, self.source)


@dataclass
class ParsedFile:
    """What one dependency file told us, and what it could not tell us."""
    path: str
    kind: str
    components: list[RawComponent] = field(default_factory=list)
    has_edges: bool = False
    limitations: list[str] = field(default_factory=list)
    root_dependencies: list[RawDependency] = field(default_factory=list)
    resolution_markers: list[str] = field(default_factory=list)
    resolution_mode: str = "selected"

    @property
    def names(self) -> set[str]:
        return {component.key for component in self.components}


@dataclass(frozen=True)
class ImportSite:
    """One import statement, with where it was found."""
    module: str
    file: str
    line: int

    @property
    def root(self) -> str:
        return self.module.split(".")[0]


@dataclass
class ImportScan:
    sites: list[ImportSite] = field(default_factory=list)
    files_scanned: int = 0
    unreadable: list[str] = field(default_factory=list)

    @property
    def roots(self) -> set[str]:
        return {site.root for site in self.sites}

    def first_for(self, module: str) -> Optional[ImportSite]:
        """Earliest site importing that top-level module, in a stable order."""
        matches = sorted((site for site in self.sites if site.root == module),
                         key=lambda site: (site.file, site.line))
        return matches[0] if matches else None


__all__ = [
    "canonical",
    "RawDependency",
    "RawComponent",
    "ParsedFile",
    "ImportSite",
    "ImportScan",
]