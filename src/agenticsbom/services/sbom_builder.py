
"""Turning a parsed dependency file into the `SBOMResult` contract.

The quality status is computed, never declared.

- COMPLETE requires exact versions, known dependency types and evidence.
- PARTIAL means that some information is intentionally unknown or unavailable.
- INSUFFICIENT_DATA means that there is nothing usable to analyse.

The all_variants mode preserves alternative resolutions without inventing
an unconditional dependency graph.
"""
from __future__ import annotations

from typing import Optional, Sequence

from agenticsbom.schemas import (
    ROOT,
    AnalysisTarget,
    Component,
    ConditionalEdge,
    DependencyType,
    Ecosystem,
    SBOMQuality,
    SBOMQualityReport,
    SBOMResult,
    Scope,
)
from agenticsbom.runtime.inventory import (
    ParsedFile,
    RawComponent,
    RawDependency,
)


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
        frontier.extend(
            (child, level + 1)
            for child in children.get(purl, [])
        )

    return depth


def _purl(raw: RawComponent) -> str:
    """Build the existing PyPI PURL representation."""
    base = f"pkg:pypi/{raw.key}"
    return f"{base}@{raw.version}" if raw.version else base


def _build_selected(
    parsed: ParsedFile,
    target: AnalysisTarget,
) -> SBOMResult:
    """Build the traditional graph for one selected resolution."""
    by_key: dict[str, RawComponent] = {}

    for raw in parsed.components:
        by_key.setdefault(raw.key, raw)

    purl_of = {
        key: _purl(raw)
        for key, raw in by_key.items()
    }

    edges: list[tuple[str, str]] = []
    seen_edges: set[tuple[str, str]] = set()

    if parsed.has_edges:
        for key, raw in by_key.items():
            for dependency in raw.dependencies:
                child = purl_of.get(dependency.key)

                if child and child != purl_of[key]:
                    edge = (purl_of[key], child)
                    if edge not in seen_edges:
                        seen_edges.add(edge)
                        edges.append(edge)

    reachable_as_child = {
        child for _, child in edges
    }

    for key, raw in by_key.items():
        is_root_level = (
            raw.direct
            or (
                parsed.has_edges
                and purl_of[key] not in reachable_as_child
            )
        )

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

        components.append(
            Component(
                purl=purl,
                name=raw.name,
                version=raw.version,
                version_exact=raw.version_exact,
                ecosystem=Ecosystem.PYPI,
                dependency_type=dependency_type,
                scope=Scope.RUNTIME,
                parent_purls=sorted({
                    parent
                    for parent, child in edges
                    if child == purl and parent != ROOT
                }),
                depth=level,
                origin_file=parsed.path,
            )
        )

    components.sort(key=lambda component: component.purl)
    edges.sort()

    quality = _quality(parsed, components)

    return SBOMResult(
        target=target,
        components=components,
        edges=edges,
        quality=quality,
        resolution_mode="selected",
    )


def _match_variant(
    dependency: RawDependency,
    candidates: list[RawComponent],
) -> tuple[Optional[RawComponent], str]:
    """Resolve a dependency only when its variant is unambiguous.

    A declared version or source narrows the candidate set.
    Missing information is not guessed.
    """
    matches = [
        candidate
        for candidate in candidates
        if (
            dependency.version is None
            or candidate.version == dependency.version
        )
        and (
            dependency.source is None
            or candidate.source == dependency.source
        )
    ]

    if len(matches) == 1:
        return matches[0], "matched"

    if not matches:
        return None, "unresolved"

    return None, "ambiguous"


def _build_all_variants(
    parsed: ParsedFile,
    target: AnalysisTarget,
) -> SBOMResult:
    """Preserve every package variant and its conditional relationships."""
    by_variant: dict[
        tuple[str, Optional[str], Optional[str]],
        RawComponent,
    ] = {}

    for raw in parsed.components:
        existing = by_variant.get(raw.variant_key)

        if existing is not None and existing != raw:
            raise ValueError(
                "Conflicting records found for the same package variant: "
                f"{raw.variant_key!r}"
            )

        by_variant[raw.variant_key] = raw

    by_key: dict[str, list[RawComponent]] = {}

    for raw in by_variant.values():
        by_key.setdefault(raw.key, []).append(raw)

    purl_of_variant: dict[
        tuple[str, Optional[str], Optional[str]],
        str,
    ] = {}

    purl_owners: dict[
        str,
        tuple[str, Optional[str], Optional[str]],
    ] = {}

    for variant_key, raw in by_variant.items():
        purl = _purl(raw)
        previous_owner = purl_owners.get(purl)

        if previous_owner is not None and previous_owner != variant_key:
            raise ValueError(
                "Distinct package variants map to the same PURL: "
                f"{purl}. Their source identities cannot be represented "
                "separately with the current PURL format."
            )

        purl_owners[purl] = variant_key
        purl_of_variant[variant_key] = purl

    components: list[Component] = []

    for variant_key, raw in by_variant.items():
        components.append(
            Component(
                purl=purl_of_variant[variant_key],
                name=raw.name,
                version=raw.version,
                version_exact=raw.version_exact,
                ecosystem=Ecosystem.PYPI,
                dependency_type=DependencyType.UNKNOWN,
                scope=Scope.RUNTIME,
                parent_purls=[],
                depth=None,
                origin_file=parsed.path,
            )
        )

    components.sort(key=lambda component: component.purl)

    conditional_edges: list[ConditionalEdge] = []
    seen_edges: set[tuple] = set()
    extra_limitations: list[str] = []

    def add_conditional_edge(
        parent_purl: str,
        child: RawComponent,
        *,
        parent_markers: list[str],
        dependency_marker: Optional[str],
    ) -> None:
        child_purl = purl_of_variant[child.variant_key]

        if parent_purl == child_purl:
            return

        resolution_markers = list(parsed.resolution_markers)
        child_markers = list(child.resolution_markers)

        identity = (
            parent_purl,
            child_purl,
            tuple(resolution_markers),
            tuple(parent_markers),
            dependency_marker,
            tuple(child_markers),
        )

        if identity in seen_edges:
            return

        seen_edges.add(identity)

        conditional_edges.append(
            ConditionalEdge(
                parent_purl=parent_purl,
                child_purl=child_purl,
                resolution_markers=resolution_markers,
                parent_markers=list(parent_markers),
                dependency_marker=dependency_marker,
                child_markers=child_markers,
            )
        )

    def record_unresolved(
        dependency: RawDependency,
        parent_name: str,
        reason: str,
    ) -> None:
        if reason == "ambiguous":
            message = (
                f"Dependency '{dependency.name}' declared by "
                f"'{parent_name}' matches multiple package variants; "
                "conditional edge omitted."
            )
        else:
            message = (
                f"Dependency '{dependency.name}' declared by "
                f"'{parent_name}' could not be matched to a resolved "
                "package variant; conditional edge omitted."
            )

        if message not in extra_limitations:
            extra_limitations.append(message)

    # Project root -> direct dependency variants.
    for dependency in parsed.root_dependencies:
        candidates = by_key.get(dependency.key, [])
        child, status = _match_variant(dependency, candidates)

        if child is None:
            record_unresolved(dependency, "project root", status)
            continue

        add_conditional_edge(
            ROOT,
            child,
            parent_markers=[],
            dependency_marker=dependency.marker,
        )

    # Parent variant -> dependency variant.
    for parent in by_variant.values():
        parent_purl = purl_of_variant[parent.variant_key]

        for dependency in parent.dependencies:
            candidates = by_key.get(dependency.key, [])
            child, status = _match_variant(dependency, candidates)

            if child is None:
                record_unresolved(dependency, parent.name, status)
                continue

            add_conditional_edge(
                parent_purl,
                child,
                parent_markers=list(parent.resolution_markers),
                dependency_marker=dependency.marker,
            )

    conditional_edges.sort(
        key=lambda edge: (
            edge.parent_purl,
            edge.child_purl,
            edge.dependency_marker or "",
        )
    )

    quality = _quality(
        parsed,
        components,
        extra_limitations=extra_limitations,
        force_partial=True,
    )

    return SBOMResult(
        target=target,
        components=components,
        edges=[],
        quality=quality,
        resolution_mode="all_variants",
        conditional_edges=conditional_edges,
    )


def build(parsed: ParsedFile, target: AnalysisTarget) -> SBOMResult:
    """One parsed file in, one validated SBOM out."""
    if parsed.resolution_mode == "all_variants":
        return _build_all_variants(parsed, target)

    if parsed.resolution_mode != "selected":
        raise ValueError(
            f"Unsupported resolution mode: {parsed.resolution_mode!r}"
        )

    return _build_selected(parsed, target)


def _quality(
    parsed: ParsedFile,
    components: list[Component],
    *,
    extra_limitations: Optional[Sequence[str]] = None,
    force_partial: bool = False,
) -> SBOMQualityReport:
    exact = sum(
        1 for component in components
        if component.version_exact
    )
    unknown_versions = sum(
        1 for component in components
        if component.version is None
    )
    unknown_type = sum(
        1 for component in components
        if component.dependency_type is DependencyType.UNKNOWN
    )

    limitations = list(parsed.limitations)

    if extra_limitations:
        for limitation in extra_limitations:
            if limitation not in limitations:
                limitations.append(limitation)

    if force_partial:
        status = SBOMQuality.PARTIAL
        limitations.append(
            "All package resolution variants are preserved. "
            "No environment was selected, so dependency types and "
            "unconditional dependency relationships remain unknown."
        )

        if not components:
            limitations.append("no component found")

        justification = (
            f"Inventory read from {parsed.kind} in all_variants mode: "
            "conditional resolutions are preserved without selecting "
            "one environment."
        )

    elif not components:
        status = SBOMQuality.INSUFFICIENT_DATA
        justification = (
            f"{parsed.kind} was read but declares no dependency: "
            "there is nothing to analyse."
        )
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

        justification = (
            f"Inventory read from {parsed.kind}: "
            + ", ".join(reasons)
            + "."
        )

    else:
        status = SBOMQuality.COMPLETE
        justification = (
            f"Chaque composant est résolu à partir de {parsed.kind} "
            "avec une version exacte et un type de dépendance connu."
        )

    evidence = (
        [
            f"{parsed.kind} parsed, all {len(components)} components resolved "
            "with an exact version and a known dependency type"
        ]
        if status is SBOMQuality.COMPLETE
        else []
    )

    return SBOMQualityReport(
        status=status,
        justification=justification,
        files_detected=[parsed.path],
        lockfile_present=parsed.kind.endswith(".lock"),
        n_components=len(components),
        n_direct=sum(
            1 for c in components
            if c.dependency_type is DependencyType.DIRECT
        ),
        n_transitive=sum(
            1 for c in components
            if c.dependency_type is DependencyType.TRANSITIVE
        ),
        n_unknown_dependency_type=unknown_type,
        n_exact_versions=exact,
        n_unknown_versions=unknown_versions,
        completeness_evidence=evidence,
        limitations=limitations,
    )


__all__ = ["build"]
