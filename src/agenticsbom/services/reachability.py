"""Package-level reachability: is the vulnerable package actually used?

This is where the research question is answered. Four states, and the rules that
produce them, in order:

| State | When |
|---|---|
| `POTENTIALLY_USED` | the package is imported somewhere in the analysed code |
| `POTENTIALLY_USED` | it is transitive and one of its parents is imported, with the dependency path as evidence |
| `NOT_DEMONSTRATED` | nothing imports it, and we knew where to look |
| `UNKNOWN` | the import name is not known, or there was nothing to analyse |

`REACHABLE` is deliberately **not** produced here. It would require showing that the
vulnerable function itself is called, which is function-level analysis (out of this
scope). Claiming it from an import alone would be exactly the overstatement the
project exists to avoid.

Symmetrically, `NOT_DEMONSTRATED` never means safe: it means no path was demonstrated
in the scope we looked at, and the scope is recorded with the finding.
"""
from __future__ import annotations

from typing import Iterable, Optional, Sequence

from agenticsbom.schemas import (
    ROOT,
    AnalysisLevel,
    Component,
    DependencyType,
    Evidence,
    ReachabilityFinding,
    ReachabilityStatus,
    SBOMResult,
    Vulnerability,
)
from agenticsbom.runtime.inventory import ImportScan
from agenticsbom.services.names import import_names

CONVENTION_LIMIT = ("the import name was derived from the package name by convention, "
                    "not from a verified mapping")


def dependency_paths(sbom: SBOMResult, purl: str, *, max_paths: int = 5) -> list[list[str]]:
    """Every path from the project root down to `purl`, shortest first."""
    parents: dict[str, list[str]] = {}
    for parent, child in sbom.edges:
        parents.setdefault(child, []).append(parent)

    paths: list[list[str]] = []
    frontier: list[list[str]] = [[purl]]
    while frontier and len(paths) < max_paths:
        path = frontier.pop(0)
        head = path[0]
        for parent in sorted(parents.get(head, [])):
            if parent == ROOT:
                paths.append(path)
            elif parent not in path:            # a cycle is not a path
                frontier.append([parent] + path)
    return paths


def _component_of(sbom: SBOMResult, purl: str) -> Optional[Component]:
    return next((c for c in sbom.components if c.purl == purl), None)


def analyse(
    vuln: Vulnerability,
    sbom: SBOMResult,
    scan: ImportScan,
    *,
    analysed_scope: Sequence[str],
) -> ReachabilityFinding:
    """One vulnerability in, one honest finding out."""
    component = _component_of(sbom, vuln.purl)
    dependency_type = component.dependency_type if component else DependencyType.UNKNOWN
    paths = dependency_paths(sbom, vuln.purl)
    names, how = import_names(vuln.package)
    limitations: list[str] = []
    evidence: list[Evidence] = []

    if how == "CONVENTION":
        limitations.append(CONVENTION_LIMIT)

    # All variants are preserved, but no single Python environment was selected.
    # Imports cannot therefore be associated reliably with a specific variant.
    if sbom.resolution_mode == "all_variants":
        variant_limitations = limitations + [
            "all package resolution variants are preserved; no single Python "
            "environment was selected, so package-level reachability cannot "
            "be determined"
        ]
        if not scan.files_scanned:
            variant_limitations.append("no Python file could be analysed")

        return _finding(
            vuln, dependency_type, ReachabilityStatus.UNKNOWN, paths, [],
            analysed_scope, variant_limitations, "LOW",
            "No single Python environment was selected; imports cannot be "
            "reliably associated with a specific resolved package variant."
        )

    # 1. nothing to look at
    if not scan.files_scanned:
        return _finding(vuln, dependency_type, ReachabilityStatus.UNKNOWN, paths, [],
                        analysed_scope,
                        limitations + ["no Python file could be analysed"],
                        "LOW", "No source file was available to look for an import.")

    # 2. we do not know what to look for
    if how == "UNKNOWN" or not names:
        return _finding(vuln, dependency_type, ReachabilityStatus.UNKNOWN, paths, [],
                        analysed_scope,
                        limitations + [f"no import name known for {vuln.package}"],
                        "LOW", "The import name of this package could not be determined.")

    # 3. the package itself is imported
    for name in names:
        site = scan.first_for(name)
        if site is None:
            continue
        evidence.append(Evidence(kind="IMPORT", file=site.file, line=site.line,
                                 detail=f"{name} is imported by the analysed code"))
        confidence = "MEDIUM" if how == "ALIAS_TABLE" else "LOW"
        return _finding(vuln, dependency_type, ReachabilityStatus.POTENTIALLY_USED,
                        paths, evidence, analysed_scope, limitations, confidence,
                        "The package is imported; the call of the vulnerable code is "
                        "not established.")

    # 4. a parent of this transitive package is imported
    if dependency_type is DependencyType.TRANSITIVE and paths:
        for path in paths:
            for ancestor in path[:-1]:
                ancestor_component = _component_of(sbom, ancestor)
                if ancestor_component is None:
                    continue
                ancestor_names, _ = import_names(ancestor_component.name)
                for name in ancestor_names:
                    site = scan.first_for(name)
                    if site is None:
                        continue
                    evidence.append(Evidence(
                        kind="PARENT_IMPORT", file=site.file, line=site.line,
                        detail=f"{name} is imported and depends on {vuln.package}"))
                    evidence.append(Evidence(
                        kind="DEPENDENCY_PATH",
                        detail=" -> ".join([ROOT] + list(path))))
                    return _finding(
                        vuln, dependency_type, ReachabilityStatus.POTENTIALLY_USED,
                        paths, evidence, analysed_scope,
                        limitations + ["reached through a parent: the analysed code "
                                       "does not import this package directly"],
                        "LOW",
                        "A parent package is imported; whether it uses the vulnerable "
                        "code is not established.")

    # 5. nothing found, and we knew where to look
    return _finding(
        vuln, dependency_type, ReachabilityStatus.NOT_DEMONSTRATED, paths, [],
        analysed_scope,
        limitations + [
            f"no import of {', '.join(names)} found in {scan.files_scanned} file(s)",
            "static analysis only: a dynamic import or a plugin would be missed",
        ],
        "LOW",
        "No usage path was demonstrated in the analysed scope. This is not a proof "
        "that the component is safe.")


def _finding(vuln, dependency_type, status, paths, evidence, scope, limitations,
             confidence, justification) -> ReachabilityFinding:
    return ReachabilityFinding(
        vuln_id=vuln.vuln_id,
        purl=vuln.purl,
        dependency_type=dependency_type,
        status=status,
        level=AnalysisLevel.PACKAGE_LEVEL,
        dependency_paths=paths if status is not ReachabilityStatus.NOT_DEMONSTRATED else paths,
        evidence=list(evidence),
        analyzed_scope=list(scope),
        limitations=list(limitations),
        confidence=confidence,
        confidence_justification=justification,
    )


def summarise(findings: Iterable[ReachabilityFinding]) -> dict[str, int]:
    """Counts by status, with every status present even at zero.

    `NOT_DEMONSTRATED` and `UNKNOWN` are never merged with each other: one means we
    looked and found nothing, the other that we could not look.
    """
    counts = {status.value: 0 for status in ReachabilityStatus}
    for finding in findings:
        counts[finding.status.value] += 1
    return counts


__all__ = ["CONVENTION_LIMIT", "dependency_paths", "analyse", "summarise"]
