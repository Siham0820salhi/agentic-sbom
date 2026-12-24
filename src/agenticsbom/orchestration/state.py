"""The shared state of the scan graph, and the reducers that merge concurrent writes.

A node returns a *partial* state: only the keys it changed. When several nodes run at
the same time (one task per source, then one per vulnerability), they all write into
the same keys, and a **reducer** says how to combine those writes.

Choosing the reducer is not a detail. Two of them decide whether a result that is
written twice -- after a resume, or after a retry -- is counted once or twice:

- `findings` and `remediation_items` **merge by key**: writing the same finding again
  replaces it. A list that concatenated would count it twice and inflate every number
  in the report.
- `events` and `errors` **concatenate**: a trace is a history, repetition is the truth.

This module imports no graph library on purpose: `Annotated` comes from `typing`, so
the state and its reducers are ordinary Python, testable without LangGraph. Only
`graph.py` will import LangGraph (task E6-03).

Nothing secret ever enters here: no API key, no HTTP client, no rate limiter, no
database connection, and no raw advisory text (those stay in the cache and are re-read
on demand). See docs/step7_langgraph_workflow.md section 2.
"""
from __future__ import annotations

from typing import Annotated, Any, Optional, TypedDict

from agenticsbom.runtime.contracts import (
    NodeError,
    RepoInventory,
    RunConfig,
    RunStatus,
    SourceRawResult,
    TraceEvent,
)
from agenticsbom.schemas import (
    A1Choice,
    A2Reconciliation,
    A5Section,
    AnalysisTarget,
    FactSheet,
    ReachabilityFinding,
    RemediationItem,
    SBOMResult,
    SourceAvailability,
    VulnerabilityResult,
)

#: Separator of the composite key used for findings and remediation items.
#: An advisory identifier never contains it (CVE-..., GHSA-..., PYSEC-...), so the two
#: halves can always be split apart again.
KEY_SEPARATOR = "|"


def item_key(vuln_id: str, purl: str) -> str:
    """The stable key of a per-vulnerability result.

    The design of step 7 wrote this key as a tuple `(vuln_id, purl)`. A string is used
    instead, because the state is serialised into SQLite checkpoints and a tuple is not
    a valid key in JSON. The information is the same; only the shape is safer.
    """
    if KEY_SEPARATOR in vuln_id:
        raise ValueError(f"a vulnerability id must not contain {KEY_SEPARATOR!r}: {vuln_id!r}")
    if not vuln_id or not purl:
        raise ValueError("item_key needs both a vulnerability id and a purl")
    return f"{vuln_id}{KEY_SEPARATOR}{purl}"


def split_item_key(key: str) -> tuple[str, str]:
    """Inverse of `item_key`. Splits on the first separator, so a purl may contain one."""
    vuln_id, separator, purl = key.partition(KEY_SEPARATOR)
    if not separator or not vuln_id or not purl:
        raise ValueError(f"malformed item key: {key!r}")
    return vuln_id, purl


# ------------------------------------------------------------------ reducers
def concat(left: Optional[list], right: Optional[list]) -> list:
    """History: everything that happened, in order. Used for events and errors."""
    if not left:
        return list(right or [])
    if not right:
        return list(left)
    return list(left) + list(right)


def sum_counters(left: Optional[dict], right: Optional[dict]) -> dict:
    """Counters add up across parallel tasks: API calls, cache hits, tokens."""
    merged = dict(left or {})
    for name, value in (right or {}).items():
        merged[name] = merged.get(name, 0) + value
    return merged


def merge_by_key(left: Optional[dict], right: Optional[dict]) -> dict:
    """Results: the newest write for a key replaces the previous one.

    This is what makes a node idempotent. Re-running the analysis of one vulnerability,
    after a resume or a retry, overwrites its entry instead of adding a second one.
    """
    if not right:
        return dict(left or {})
    merged = dict(left or {})
    merged.update(right)
    return merged


# --------------------------------------------------------------------- state
class ScanState(TypedDict, total=False):
    """The shared state. `total=False` because a node returns only what it changed.

    Keys written by parallel tasks carry a reducer; the others are simply overwritten
    by the last writer, which is LangGraph's default behaviour.
    """

    # --- input, written once ---
    scan_id: str
    target: AnalysisTarget
    run_config: RunConfig
    use_syft: bool

    # --- tracking ---
    run_status: RunStatus
    errors: Annotated[list[NodeError], concat]
    events: Annotated[list[TraceEvent], concat]
    counters: Annotated[dict[str, int], sum_counters]

    # --- agent 1: SBOM and supplementary inventory ---
    inventory: RepoInventory
    a1_choices: list[A1Choice]
    a1_choice_id: str
    sbom: SBOMResult
    syft_result: dict[str, Any]
    analysis_packages: list[dict[str, str]]

    # --- agent 2: vulnerabilities (fan-out by source, then by batch of CVE) ---
    source_results: Annotated[dict[str, SourceRawResult], merge_by_key]
    availability: Annotated[dict[str, SourceAvailability], merge_by_key]
    vuln_result: VulnerabilityResult
    a2_issues: A2Reconciliation

    # --- agent 3: reachability (fan-out by vulnerability) ---
    findings: Annotated[dict[str, ReachabilityFinding], merge_by_key]

    # --- agent 4: remediation (fan-out by vulnerability) ---
    remediation_items: Annotated[dict[str, RemediationItem], merge_by_key]

    # --- human review ---
    review_queue: list
    human_decisions: Annotated[dict[str, Any], merge_by_key]

    # --- agent 5: reporting ---
    fact_sheet: FactSheet
    sections: Annotated[dict[str, A5Section], merge_by_key]
    a5_validation_errors: dict[str, list[str]]
    a5_validation_warnings: dict[str, list[str]]
    report_paths: Annotated[dict[str, str], merge_by_key]


#: Keys fed by parallel tasks, with the reducer each one uses. Kept next to the state
#: so a test can check that the two never drift apart.
REDUCED_KEYS: dict[str, Any] = {
    "errors": concat,
    "events": concat,
    "counters": sum_counters,
    "source_results": merge_by_key,
    "availability": merge_by_key,
    "findings": merge_by_key,
    "remediation_items": merge_by_key,
    "human_decisions": merge_by_key,
    "sections": merge_by_key,
    "report_paths": merge_by_key,
}

def new_state(
    scan_id: str,
    target: AnalysisTarget,
    run_config: RunConfig,
    *,
    use_syft: bool = False,
) -> ScanState:
    """The state a run starts from. Every reduced key starts empty, never None, so a
    node can read it without checking."""
    return ScanState(
        scan_id=scan_id,
        target=target,
        run_config=run_config,
        use_syft=use_syft,
        run_status=RunStatus.QUEUED,
        errors=[],
        events=[],
        counters={},
        source_results={},
        availability={},
        findings={},
        remediation_items={},
        review_queue=[],
        human_decisions={},
        sections={},
        a5_validation_errors={},
        a5_validation_warnings={},
        report_paths={},
    )


__all__ = [
    "KEY_SEPARATOR", "item_key", "split_item_key",
    "concat", "sum_counters", "merge_by_key",
    "ScanState", "REDUCED_KEYS", "new_state",
]
