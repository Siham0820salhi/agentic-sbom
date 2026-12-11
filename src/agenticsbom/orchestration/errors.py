"""Failure handling in the graph, and the rule that decides the final status.

Two ideas from the design (docs/step7_langgraph_workflow.md section 10):

1. **An expected failure is a value, not an exception.** A source answering 429, a
   partial SBOM, a symbol that could not be validated: all of those travel as typed
   values and the flow continues.
2. **An unexpected failure inside a parallel task must not kill the others.** One
   vulnerability whose analysis crashes becomes an `UNKNOWN` finding carrying the
   limitation "analysis error", plus a `NodeError`. The eleven other analyses finish.

A failure in a *sequential* node is deliberately **not** caught: it propagates, the run
fails, and the checkpoint allows a restart from the last successful step. Swallowing it
would produce a report built on a stage that never ran.

The final status is computed by a deterministic rule, never guessed, and it comes with
the **reasons** that produced it, as codes rather than sentences: the dashboard writes
them in English and the report in French.
"""
from __future__ import annotations

import functools
from enum import Enum
from typing import Any, Callable, Mapping, Optional, Sequence

from agenticsbom.orchestration.state import ScanState
from agenticsbom.runtime.contracts import (
    ErrorCategory,
    NodeError,
    RunStatus,
    Severity,
)
from agenticsbom.schemas import (
    AnalysisLevel,
    DependencyType,
    ReachabilityFinding,
    ReachabilityStatus,
    SBOMQuality,
    SourceStatus,
)
from agenticsbom.security.secrets import SecretRegistry, safe_exception_message

#: Written in the `limitations` of a finding produced by a failure. The report groups
#: unknown results by their reason, so this string is a marker, not prose.
ANALYSIS_ERROR = "analysis error"


class PartialReason(str, Enum):
    """Why a run is `COMPLETED_PARTIAL`. Codes, so each surface writes its own words."""
    SOURCE_FAILED = "SOURCE_FAILED"
    SBOM_NOT_COMPLETE = "SBOM_NOT_COMPLETE"
    NODE_ERROR = "NODE_ERROR"
    UNKNOWN_FROM_ERROR = "UNKNOWN_FROM_ERROR"


def build_node_error(
    node: str,
    exc: BaseException,
    *,
    occurred_at,
    category: ErrorCategory = ErrorCategory.UNEXPECTED_IN_PARALLEL_TASK,
    payload: Optional[Mapping[str, Any]] = None,
    secrets: Optional[SecretRegistry] = None,
) -> NodeError:
    """Turn an exception into a contract, with its message already redacted."""
    payload = payload or {}
    return NodeError(
        node=node,
        category=category,
        severity=Severity.ERROR,
        message=safe_exception_message(exc, secrets),
        exception_type=type(exc).__name__,
        vuln_id=payload.get("vuln_id"),
        purl=payload.get("purl"),
        occurred_at=occurred_at,
    )


def unknown_finding(payload: Mapping[str, Any], error: NodeError) -> dict[str, Any]:
    """The honest result of a per-vulnerability task that crashed.

    It is `UNKNOWN`, never `NOT_DEMONSTRATED`: nothing was analysed, so nothing can be
    said about the absence of a path. The limitation says the analysis failed.
    """
    finding = ReachabilityFinding(
        vuln_id=payload["vuln_id"],
        purl=payload["purl"],
        dependency_type=DependencyType.UNKNOWN,
        status=ReachabilityStatus.UNKNOWN,
        level=AnalysisLevel.PACKAGE_LEVEL,
        limitations=[f"{ANALYSIS_ERROR}: {error.message}"],
        confidence="LOW",
        confidence_justification="The analysis failed before it could conclude.",
    )
    return {"findings": {payload["key"]: finding}}


def isolated_node(
    func: Callable[..., Mapping[str, Any]],
    *,
    node: str,
    clock,
    fallback: Optional[Callable[[Mapping[str, Any], NodeError], Mapping[str, Any]]] = None,
    secrets: Optional[SecretRegistry] = None,
):
    """Wrap a node that runs inside a fan-out, so one failure does not kill the others.

    On failure the wrapper returns a state update carrying the `NodeError` and, when a
    `fallback` is given, a typed result in place of the missing one. It never returns
    nothing: a silent hole in the results would be read as "no finding" later on.
    """

    @functools.wraps(func)
    def wrapper(payload: Mapping[str, Any]) -> Mapping[str, Any]:
        try:
            return func(payload)
        except Exception as exc:  # noqa: BLE001 - isolating is the whole point
            error = build_node_error(node, exc, occurred_at=clock.now(),
                                     payload=payload, secrets=secrets)
            update: dict[str, Any] = {"errors": [error]}
            if fallback is not None:
                update.update(fallback(payload, error))
            return update

    return wrapper


def sequential_node(func: Callable[..., Mapping[str, Any]], *, node: str):
    """Marks a node whose failure must propagate.

    It does not catch anything, on purpose: a stage that did not run must not be
    followed by stages pretending it did. The checkpoint allows a restart.
    """

    @functools.wraps(func)
    def wrapper(state: ScanState) -> Mapping[str, Any]:
        return func(state)

    wrapper.propagates_failures = True  # type: ignore[attr-defined]
    return wrapper


# -------------------------------------------------------------- final status
def partial_reasons(state: ScanState) -> list[PartialReason]:
    """Every reason the coverage of this run is incomplete, in a stable order."""
    reasons: list[PartialReason] = []

    availability = (state.get("availability") or {}).values()
    if any(entry.status is not SourceStatus.OK for entry in availability):
        reasons.append(PartialReason.SOURCE_FAILED)

    sbom = state.get("sbom")
    if sbom is not None and sbom.quality.status is not SBOMQuality.COMPLETE:
        reasons.append(PartialReason.SBOM_NOT_COMPLETE)

    if state.get("errors"):
        reasons.append(PartialReason.NODE_ERROR)

    findings = (state.get("findings") or {}).values()
    if any(any(limit.startswith(ANALYSIS_ERROR) for limit in finding.limitations)
           for finding in findings):
        reasons.append(PartialReason.UNKNOWN_FROM_ERROR)

    return reasons


def final_status(state: ScanState) -> RunStatus:
    """The deterministic rule of step 7, section 10.

    Order matters: a cancelled run stays cancelled, a run without usable inventory is
    not "partial" but stopped, and a sequential failure is a failure even if partial
    results exist.
    """
    current = state.get("run_status")
    if current is RunStatus.CANCELLED:
        return RunStatus.CANCELLED

    sbom = state.get("sbom")
    if sbom is None or sbom.quality.status is SBOMQuality.INSUFFICIENT_DATA:
        return RunStatus.STOPPED_INSUFFICIENT_DATA

    errors: Sequence[NodeError] = state.get("errors") or []
    if any(error.category is ErrorCategory.UNEXPECTED_IN_NODE for error in errors):
        return RunStatus.FAILED

    return RunStatus.COMPLETED_PARTIAL if partial_reasons(state) else RunStatus.COMPLETED


def finalize_update(state: ScanState) -> dict[str, Any]:
    """What the `finalize` node writes: the status and the reasons behind it."""
    status = final_status(state)
    update: dict[str, Any] = {"run_status": status}
    if status is RunStatus.COMPLETED_PARTIAL:
        update["counters"] = {"partial_reasons": len(partial_reasons(state))}
    return update


__all__ = [
    "ANALYSIS_ERROR", "PartialReason",
    "build_node_error", "unknown_finding", "isolated_node", "sequential_node",
    "partial_reasons", "final_status", "finalize_update",
]
