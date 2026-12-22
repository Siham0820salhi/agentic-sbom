"""CycloneDX 1.5 export, written by hand and validated by shape (decision D1).

Chosen over a library because the document we emit is small and entirely under our
control, and because a dependency added for one function would have to be pinned,
tested on Windows and justified.

Three things this export does that a plain component list does not:

- it carries the **dependency graph** (`dependencies`), not just a flat inventory, so a
  consumer can see that a vulnerable package is transitive;
- it carries the **vulnerabilities** with their CVSS rating and the package they affect;
- it carries the **VEX analysis state** of each one, through `to_vex_state`, which never
  emits `not_affected`: a reachability we did not demonstrate stays `in_triage`.

**Determinism**: the serial number is derived from the content, never random, and the
timestamp is passed in rather than read from the clock. Two exports of the same scan
are byte-identical.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any, Iterable, Mapping, Optional

from agenticsbom.schemas import (
    ROOT,
    Component,
    ReachabilityFinding,
    SBOMResult,
    Vulnerability,
    to_vex_state,
)
from agenticsbom.services import cvss as cvss_service

SPEC_VERSION = "1.5"
TOOL_NAME = "agenticsbom"

#: CycloneDX severity vocabulary, lowercase.
_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
             "LOW": "low", "NONE": "none", "UNRATED": "unknown"}

#: CVSS method names used by CycloneDX ratings.
_METHOD = {"2.0": "CVSSv2", "3.0": "CVSSv3", "3.1": "CVSSv31", "4.0": "CVSSv4"}


def _serial_number(payload: str) -> str:
    """A UUID derived from the content: stable across runs, unique across scans."""
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return (f"urn:uuid:{digest[0:8]}-{digest[8:12]}-{digest[12:16]}-"
            f"{digest[16:20]}-{digest[20:32]}")


def _component_entry(component: Component) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "type": "library",
        "bom-ref": component.purl,
        "name": component.name,
        "purl": component.purl,
    }
    if component.version:
        entry["version"] = component.version
    properties = [
        {"name": "agenticsbom:dependency_type", "value": component.dependency_type.value},
        {"name": "agenticsbom:version_exact", "value": str(component.version_exact).lower()},
    ]
    if component.depth is not None:
        properties.append({"name": "agenticsbom:depth", "value": str(component.depth)})
    entry["properties"] = properties
    return entry


def _dependencies(sbom: SBOMResult, root_ref: str) -> list[dict[str, Any]]:
    children: dict[str, list[str]] = {}
    for parent, child in sbom.edges:
        key = root_ref if parent == ROOT else parent
        children.setdefault(key, []).append(child)
    known = {component.purl for component in sbom.components} | {root_ref}
    return [{"ref": ref, "dependsOn": sorted(set(targets) & known)}
            for ref, targets in sorted(children.items())]


def _ratings(vuln: Vulnerability) -> list[dict[str, Any]]:
    ratings = []
    for score in vuln.cvss:
        ratings.append({
            "source": {"name": score.source},
            "score": score.score,
            "severity": _SEVERITY[cvss_service.severity_label(score.score)],
            "method": _METHOD.get(score.version, "other"),
            "vector": score.vector,
        })
    return ratings


def _vulnerability_entry(
    vuln: Vulnerability,
    finding: Optional[ReachabilityFinding],
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "bom-ref": f"{vuln.vuln_id}|{vuln.purl}",
        "id": vuln.vuln_id,
        "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{vuln.vuln_id}"},
        "affects": [{"ref": vuln.purl}],
    }
    if vuln.aliases:
        entry["references"] = [{"id": alias, "source": {"name": "OSV"}}
                               for alias in sorted(vuln.aliases)]
    ratings = _ratings(vuln)
    if ratings:
        entry["ratings"] = ratings

    if finding is not None:
        detail = finding.confidence_justification
        if finding.limitations:
            detail = f"{detail} Limitations: {'; '.join(finding.limitations)}"
        entry["analysis"] = {
            "state": to_vex_state(finding.status),
            "detail": detail[:1000],
        }
        entry["properties"] = [
            {"name": "agenticsbom:reachability", "value": finding.status.value},
            {"name": "agenticsbom:analysis_level", "value": finding.level.value},
        ]
    return entry


def build(
    sbom: SBOMResult,
    vulnerabilities: Iterable[Vulnerability] = (),
    findings: Optional[Mapping[str, ReachabilityFinding]] = None,
    *,
    timestamp: datetime,
    tool_version: str = "0.1.0",
    project_name: str = "analysed-project",
) -> dict[str, Any]:
    """The CycloneDX document, as a dictionary ready to be serialised."""
    findings = findings or {}
    root_ref = f"{project_name}@root"

    components = [_component_entry(component) for component in sbom.components]
    vulnerability_entries = []
    for vuln in vulnerabilities:
        key = f"{vuln.vuln_id}|{vuln.purl}"
        vulnerability_entries.append(_vulnerability_entry(vuln, findings.get(key)))

    document: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "version": 1,
        "metadata": {
            "timestamp": timestamp.isoformat(),
            "tools": [{"vendor": "agenticsbom", "name": TOOL_NAME, "version": tool_version}],
            "component": {"type": "application", "bom-ref": root_ref, "name": project_name},
            "properties": [
                {
                    "name": "agenticsbom:sbom_quality",
                    "value": sbom.quality.status.value,
                },
                {
                    "name": "agenticsbom:justification",
                    "value": sbom.quality.justification,
                },
                {
                    "name": "agenticsbom:resolution_mode",
                    "value": sbom.resolution_mode,
                },
                *[
                    {
                        "name": "agenticsbom:conditional_edge",
                        "value": json.dumps(
                            edge.model_dump(mode="json"),
                            sort_keys=True,
                            separators=(",", ":"),
                        ),
                    }
                    for edge in sbom.conditional_edges
                ],
            ],
        },
        "components": components,
        "dependencies": _dependencies(sbom, root_ref),
    }
    if vulnerability_entries:
        document["vulnerabilities"] = vulnerability_entries

    document["serialNumber"] = _serial_number(
        json.dumps({"c": components, "v": vulnerability_entries}, sort_keys=True))
    return document


def dumps(document: Mapping[str, Any]) -> str:
    """Stable serialisation: sorted keys, so two identical scans give identical bytes."""
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False)


__all__ = ["SPEC_VERSION", "build", "dumps"]
