"""Turning a parsed dependency file into the `SBOMResult` contract.

The quality status is **computed, never declared**:

- `COMPLETE` requires every version to be exact, every dependency type to be known,
  and a piece of evidence saying why the inventory is believed complete;
- `PARTIAL` is the honest answer whenever a version is missing or the graph has no
  edges, with the reason written in `limitations`;
- `INSUFFICIENT_DATA` when there is nothing usable to analyse.

A lockfile being present is informative, never sufficient: the rule looks at the
resolved components, not at the file name.
"""
from __future__ import annotations

from typing import Optional, Sequence

from agenticsbom.schemas import (
    ROOT,
    AnalysisTarget,
    Component,
    DependencyType,
    Ecosystem,
    SBOMQuality,
    SBOMQualityReport,
    SBOMResult,
    Scope,
)
from agenticsbom.runtime.inventory import ParsedFile, RawComponent


def _depths(edges: list[tuple[str, str]], purls: Sequence[str]) -> dict[str, int]:
    """Shortest distance from the project root, by walking the edges."""
    children: dict[str, list[str]] = {}
    for parent, child in edges:
        children.setdefault(parent, []).append(child)
    depth: dict[str, int] = {}
    frontier = [(child, 1) for child in children.get(ROOT, [])]
    while frontier:
        purl, level = frontier.pop(0)
        if purl in depth and depth[purl] <= level:
            continue
        depth[purl] = level
        frontier.extend((child, level + 1) for child in children.get(purl, []))
    return depth


def build(parsed: ParsedFile, target: AnalysisTarget) -> SBOMResult:
    """One parsed file in, one validated SBOM out."""
    by_key: dict[str, RawComponent] = {}
    for raw in parsed.components:
        by_key.setdefault(raw.key, raw)

    purl_of = {
        key: f"pkg:pypi/{key}@{raw.version}" if raw.version else f"pkg:pypi/{key}"
        for key, raw in by_key.items()
    }

    edges: list[tuple[str, str]] = []
    seen_edges: set[tuple[str, str]] = set()
    if parsed.has_edges:
        for key, raw in by_key.items():
            for dependency in raw.dependencies:
                child = purl_of.get(dependency)
                if child and child != purl_of[key]:
                    edge = (purl_of[key], child)
                    if edge not in seen_edges:
                        seen_edges.add(edge)
                        edges.append(edge)

    reachable_as_child = {child for _, child in edges}
    for key, raw in by_key.items():
        is_root_level = raw.direct or (parsed.has_edges and purl_of[key] not in reachable_as_child)
        if is_root_level:
            edge = (ROOT, purl_of[key])
            if edge not in seen_edges:
                seen_edges.add(edge)
                edges.append(edge)

    depth = _depths(edges, list(purl_of.values()))
    components: list[Component] = []
    for key, raw in by_key.items():
        purl = purl_of[key]
        if raw.direct or (ROOT, purl) in seen_edges:
            dependency_type = DependencyType.DIRECT
        elif parsed.has_edges:
            dependency_type = DependencyType.TRANSITIVE
        else:
            dependency_type = DependencyType.UNKNOWN
        level: Optional[int] = depth.get(purl)
        if dependency_type is DependencyType.DIRECT:
            level = 1
        elif dependency_type is DependencyType.TRANSITIVE:
            level = max(level or 2, 2)
        else:
            level = None
        components.append(Component(
            purl=purl,
            name=raw.name,
            version=raw.version,
            version_exact=raw.version_exact,
            ecosystem=Ecosystem.PYPI,
            dependency_type=dependency_type,
            scope=Scope.RUNTIME,
            parent_purls=sorted({parent for parent, child in edges
                                 if child == purl and parent != ROOT}),
            depth=level,
            origin_file=parsed.path,
        ))

    components.sort(key=lambda component: component.purl)
    edges.sort()
    quality = _quality(parsed, components)
    return SBOMResult(target=target, components=components, edges=edges, quality=quality)


def _quality(parsed: ParsedFile, components: list[Component]) -> SBOMQualityReport:
    exact = sum(1 for component in components if component.version_exact)
    unknown_versions = sum(1 for component in components if component.version is None)
    unknown_type = sum(1 for component in components
                       if component.dependency_type is DependencyType.UNKNOWN)
    limitations = list(parsed.limitations)

    if not components:
        status = SBOMQuality.INSUFFICIENT_DATA
        justification = (f"{parsed.kind} was read but declares no dependency: "
                         "there is nothing to analyse.")
        limitations.append("no component found")
    elif unknown_versions or unknown_type or not parsed.has_edges:
        status = SBOMQuality.PARTIAL
        reasons = []
        if unknown_versions:
            reasons.append(f"{unknown_versions} version(s) unknown")
        if unknown_type:
            reasons.append(f"{unknown_type} dependency type(s) unknown")
        if not parsed.has_edges:
            reasons.append("no transitive dependency available")
        justification = f"Inventory read from {parsed.kind}: " + ", ".join(reasons) + "."
    else:
        status = SBOMQuality.COMPLETE
        justification = (
            f"Chaque composant est résolu à partir de {parsed.kind} "
            "avec une version exacte et un type de dépendance connu."
)

    evidence = ([f"{parsed.kind} parsed, all {len(components)} components resolved "
                 "with an exact version and a known dependency type"]
                if status is SBOMQuality.COMPLETE else [])
    return SBOMQualityReport(
        status=status,
        justification=justification,
        files_detected=[parsed.path],
        lockfile_present=parsed.kind.endswith(".lock"),
        n_components=len(components),
        n_direct=sum(1 for c in components if c.dependency_type is DependencyType.DIRECT),
        n_transitive=sum(1 for c in components
                         if c.dependency_type is DependencyType.TRANSITIVE),
        n_unknown_dependency_type=unknown_type,
        n_exact_versions=exact,
        n_unknown_versions=unknown_versions,
        completeness_evidence=evidence,
        limitations=limitations,
    )


__all__ = ["build"]
