"""The routers: pure functions that decide where the graph goes next.

They take the state and return a node name, or a fan-out plan. They import no graph
library, so each decision can be tested on its own, without LangGraph, without a node
ever running. `graph.py` (task E6-03) only translates what these functions return.

**The empty fan-out trap** (verified in the trial of step 7, section 0): when a router
returns an empty list of tasks, the join node downstream is *never executed* and the
graph stops in silence, with no error. The parade is applied once and for all here:
a fan-out is described by a `FanOut` plan that always carries the name of its join
node, and `dispatch()` returns that name when there is nothing to send. No caller can
forget it, and a test covers every planner on its empty case.

Loop caps come from section 7 of the design: they are the normal mechanism, while
LangGraph's `recursion_limit` is only the safety net.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence, Union

from agenticsbom.orchestration.state import ScanState, item_key
from agenticsbom.schemas import AdvisorySource, EnrichmentSource, SBOMQuality

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

#: A5 writes one section per identifier; the list is the one the A5 prompt accepts.
REQUIRED_SECTIONS = (
    "executive_summary", "methodology", "sbom_quality", "sources_and_provenance",
    "reachability", "risk_priorities", "remediation", "limitations",
)

#: Narration is attempted at most twice, then the deterministic template is used.
MAX_NARRATION_ATTEMPTS = 2

#: NVD is queried by CVE; the batch bounds the size of one task.
ENRICHMENT_BATCH_SIZE = 50


class Node:
    """Node names, written once so that a typo cannot silently create a dead branch."""
    A1_DETECT = "a1_detect"
    A1_CHOOSE = "a1_choose"
    A1_BUILD = "a1_build"
    A1_SYFT = "a1_syft"
    A2_PLAN = "a2_plan"
    A2_QUERY_SOURCE = "a2_query_source"
    A2_MERGE = "a2_merge"
    A2_ENRICH = "a2_enrich"
    A2_CONSOLIDATE = "a2_consolidate"
    A2_RECONCILE = "a2_reconcile"
    A3_ANALYZE_VULN = "a3_analyze_vuln"
    A3_COLLECT = "a3_collect"
    A4_PLAN_VULN = "a4_plan_vuln"
    A4_CONSOLIDATE = "a4_consolidate"
    HUMAN_REVIEW = "human_review"
    A5_FACTS = "a5_facts"
    A5_NARRATE = "a5_narrate"
    A5_VALIDATE = "a5_validate"
    A5_EXPORT = "a5_export"
    FINALIZE = "finalize"


# ------------------------------------------------------------------ fan-out
@dataclass(frozen=True)
class FanOut:
    """A parallel step: one task per item, and the node that joins them afterwards.

    `join` is mandatory. That is the whole point: a plan cannot exist without saying
    where the graph goes when it has nothing to send.
    """
    node: str
    join: str
    items: tuple[Mapping[str, Any], ...] = ()

    def __post_init__(self) -> None:
        if not self.node or not self.join:
            raise ValueError("a fan-out needs both a task node and a join node")
        if self.node == self.join:
            raise ValueError("the join node must differ from the task node")

    @property
    def is_empty(self) -> bool:
        return not self.items

    def __len__(self) -> int:
        return len(self.items)


def dispatch(plan: FanOut) -> Union[str, list[tuple[str, Mapping[str, Any]]]]:
    """Turn a plan into what a conditional edge must return.

    Empty plan -> the name of the join node, so it still runs.
    Otherwise  -> one (node, payload) pair per task, which `graph.py` wraps in `Send`.
    """
    if plan.is_empty:
        return plan.join
    return [(plan.node, item) for item in plan.items]


# ------------------------------------------------------------------ helpers
def _stop_after(state: ScanState) -> Optional[str]:
    config = state.get("run_config")
    return getattr(config, "stop_after", None)


def _chunks(values: Sequence[str], size: int) -> list[list[str]]:
    return [list(values[i:i + size]) for i in range(0, len(values), size)]


def collect_cve_ids(state: ScanState) -> list[str]:
    """CVE identifiers known after the first step of A2, sorted for reproducibility.

    They come from `source_results[*].advisory_ids`. Contract with the `a2_merge` node
    (to be honoured at task E3-08): aliases discovered while parsing the payloads must
    be written back into those lists, otherwise NVD and EPSS will only see the CVE ids
    a source returned directly.
    """
    found: set[str] = set()
    for result in (state.get("source_results") or {}).values():
        for advisory_id in getattr(result, "advisory_ids", ()) or ():
            if _CVE_RE.match(advisory_id):
                found.add(advisory_id)
    return sorted(found)


def _vulnerabilities(state: ScanState) -> list:
    result = state.get("vuln_result")
    return list(getattr(result, "vulnerabilities", ()) or ())


def _context(state: ScanState) -> dict[str, Any]:
    """The context every parallel task needs.

    A node reached by a fan-out receives **only its payload**, never the whole state
    (constraint of LangGraph's `Send`, met while wiring the graph at task E6-03). Each
    task must therefore be self-sufficient, so the identifiers and the configuration
    travel with it. No secret is involved: `RunConfig` holds none.
    """
    return {"scan_id": state.get("scan_id"), "run_config": state.get("run_config")}


def _component_purls(state: ScanState) -> list[str]:
    sbom = state.get("sbom")
    return [component.purl for component in getattr(sbom, "components", ()) or ()]


# ------------------------------------------------------------------ routers
def route_after_a1_build(state: ScanState) -> str:
    """Run Syft whenever it was requested, even if the primary SBOM is insufficient."""

    if state.get("use_syft", False):
        return Node.A1_SYFT

    return route_after_a1(state)


def route_after_a1(state: ScanState) -> str:
    """Continue when either the primary SBOM or the Syft inventory provides packages.

    A PARTIAL SBOM remains sufficient to continue. Syft can also provide an
    independent inventory when the primary SBOM is missing or insufficient.
    """
    if _stop_after(state) == "a1":
        return Node.FINALIZE

    sbom = state.get("sbom")
    primary_usable = (
        sbom is not None
        and sbom.quality.status != SBOMQuality.INSUFFICIENT_DATA
    )

    syft_packages = state.get("analysis_packages") or []

    if primary_usable or syft_packages:
        return Node.A2_PLAN

    return Node.FINALIZE


def route_after_a2(state: ScanState) -> str:
    """No vulnerability is not a reason to stop: the report must still be written, and
    it must say whether that result is conclusive."""
    if _stop_after(state) == "a2":
        return Node.FINALIZE
    if not _vulnerabilities(state):
        return Node.A5_FACTS
    return Node.A3_ANALYZE_VULN


def route_after_a3(state: ScanState) -> str:
    """Every status goes on to A4, UNKNOWN included: an unknown reachability still
    deserves a remediation option and a line in the report."""
    if _stop_after(state) == "a3":
        return Node.FINALIZE
    return Node.A4_PLAN_VULN


def route_after_a4(state: ScanState) -> str:
    """Human review happens once, before A5, and only in interactive mode.

    In non-interactive mode the items stay pending in the report. That mode is
    mandatory for the tests and for the evaluation.
    """
    if _stop_after(state) == "a4":
        return Node.FINALIZE
    config = state.get("run_config")
    interactive = bool(getattr(config, "interactive", False))
    if interactive and state.get("review_queue"):
        return Node.HUMAN_REVIEW
    return Node.A5_FACTS


def missing_sections(state: ScanState) -> list[str]:
    """Sections the narrator still owes, in the order of the report."""
    produced = set(state.get("sections") or {})
    return [name for name in REQUIRED_SECTIONS if name not in produced]

def invalid_sections(state) -> list[str]:
    """Return sections rejected by the latest A5 validation."""
    errors = state.get("a5_validation_errors") or {}
    return sorted(errors)

def route_after_a5(state):
    """Retry narration when required sections are missing or invalid."""
    missing = missing_sections(state)
    invalid = invalid_sections(state)

    attempts = (state.get("counters") or {}).get("a5_narrate_attempts", 0)

    if (missing or invalid) and attempts < MAX_NARRATION_ATTEMPTS:
        return Node.A5_NARRATE

    return Node.A5_EXPORT


# ----------------------------------------------------------------- planners
def _analysis_packages(state: ScanState) -> list[dict[str, str]]:
    """Merge lockfile and Syft inventories without changing the main SBOM."""

    packages: dict[tuple[str, str], dict[str, str]] = {}

    def key(name: str, version: str) -> tuple[str, str]:
        normalized = re.sub(r"[-_.]+", "-", name).lower()
        return normalized, version

    sbom = state.get("sbom")

    # 1. Inventory from the primary SBOM.
    for component in getattr(sbom, "components", ()) or ():
        if not component.name or not component.version:
            continue

        package_key = key(component.name, component.version)
        packages[package_key] = {
            "name": component.name,
            "version": component.version,
            "purl": component.purl,
            "origin": "LOCKFILE",
        }

    # 2. Supplementary inventory from Syft.
    for component in state.get("analysis_packages") or []:
        name = component.get("name")
        version = component.get("version")

        if not name or not version:
            continue

        package_key = key(name, version)

        if package_key in packages:
            packages[package_key]["origin"] = "BOTH"

            # Conserver le PURL du SBOM principal s'il existe.
            # Sinon, récupérer celui fourni par Syft.
            if not packages[package_key].get("purl") and component.get("purl"):
                packages[package_key]["purl"] = component["purl"]

        else:
            packages[package_key] = {
                "name": name,
                "version": version,
                "purl": component.get("purl", ""),
                "origin": "SYFT",
            }

    return sorted(
        packages.values(),
        key=lambda package: (
            package["name"].lower(),
            package["version"],
        ),
    )

def plan_source_queries(state: ScanState) -> FanOut:
    """One task per enabled source, using the merged package inventory."""

    config = state.get("run_config")
    sources = list(getattr(config, "enabled_sources", ()) or ())
    context = _context(state)

    packages = _analysis_packages(state)
    purls = [
        package["purl"]
        for package in packages
        if package.get("purl")
    ]

    items = tuple(
        {
            **context,
            "source": source.value,
            "purls": purls,
            "packages": packages,
        }
        for source in sources
    )

    return FanOut(
        node=Node.A2_QUERY_SOURCE,
        join=Node.A2_MERGE,
        items=items,
    )

def plan_enrichment(state: ScanState) -> FanOut:
    """Second step of A2: NVD by batch of CVE, then the priority signals.

    NVD depends on the CVE aliases found in the first step, which is why A2 needs two
    steps rather than one. KEV is a single catalogue download; the identifiers are
    passed so the client can filter without a second pass.
    """
    cve_ids = collect_cve_ids(state)
    if not cve_ids:
        return FanOut(node=Node.A2_ENRICH, join=Node.A2_CONSOLIDATE)

    config = state.get("run_config")
    enabled = set(getattr(config, "enabled_sources", ()) or ())
    context = _context(state)
    items: list[Mapping[str, Any]] = []
    if AdvisorySource.NVD in enabled:
        items.extend({**context, "source": AdvisorySource.NVD.value, "cve_ids": batch}
                     for batch in _chunks(cve_ids, ENRICHMENT_BATCH_SIZE))
    items.append({**context, "source": EnrichmentSource.EPSS.value, "cve_ids": cve_ids})
    items.append({**context, "source": EnrichmentSource.KEV.value, "cve_ids": cve_ids})
    return FanOut(node=Node.A2_ENRICH, join=Node.A2_CONSOLIDATE, items=tuple(items))


def plan_reachability(state: ScanState) -> FanOut:
    """One task per vulnerability, with its primary-SBOM provenance."""

    context = _context(state)
    sbom = state.get("sbom")

    primary_purls = {
        component.purl
        for component in (getattr(sbom, "components", ()) or ())
        if getattr(component, "purl", None)
    }

    items = tuple(
        {
            **context,
            "key": item_key(vuln.vuln_id, vuln.purl),
            "vuln_id": vuln.vuln_id,
            "purl": vuln.purl,
            "vulnerability": vuln,
            "in_primary_sbom": vuln.purl in primary_purls,
        }
        for vuln in _vulnerabilities(state)
    )

    return FanOut(
        node=Node.A3_ANALYZE_VULN,
        join=Node.A3_COLLECT,
        items=items,
    )

def plan_remediation(state: ScanState) -> FanOut:
    """One task per vulnerability as well. Grouping by package happens afterwards, in
    code, inside the consolidation node.

    The reachability finding travels with the task, because remediation priority
    depends on it. `None` when A3 produced nothing for that key: the node must treat
    the absence as unknown, never as an absence of risk.
    """
    context = _context(state)
    findings = state.get("findings") or {}
    items = []
    for vuln in _vulnerabilities(state):
        key = item_key(vuln.vuln_id, vuln.purl)
        items.append({**context, "key": key, "vuln_id": vuln.vuln_id, "purl": vuln.purl,
                      "vulnerability": vuln, "finding": findings.get(key)})
    return FanOut(node=Node.A4_PLAN_VULN, join=Node.A4_CONSOLIDATE, items=tuple(items))


#: Every planner of the graph. A test walks this list and checks the empty case of
#: each one, so a planner added later cannot escape the trap.
PLANNERS = (plan_source_queries, plan_enrichment, plan_reachability, plan_remediation)

#: Every router of the graph, for the same reason.
ROUTERS = (
    route_after_a1_build,
    route_after_a1,
    route_after_a2,
    route_after_a3,
    route_after_a4,
    route_after_a5,
)


__all__ = [
    "Node", "FanOut", "dispatch",
    "REQUIRED_SECTIONS", "MAX_NARRATION_ATTEMPTS", "ENRICHMENT_BATCH_SIZE",
    "collect_cve_ids", "missing_sections", "invalid_sections",
    "route_after_a1", "route_after_a1_build", "route_after_a2", "route_after_a3", "route_after_a4",
    "route_after_a5",
    "plan_source_queries", "plan_enrichment", "plan_reachability", "plan_remediation",
    "PLANNERS", "ROUTERS",
]
