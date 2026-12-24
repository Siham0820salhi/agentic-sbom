"""Fake nodes: a complete, deterministic implementation of the 19 graph nodes.

They produce plausible contract objects without network, LLM, file or clock, so the
whole graph can be executed and its wiring verified before a single agent exists
(tasks E6-03 and E6-06).

Each node records its call, so a test can assert on what ran and in which order.
Nodes reached by a fan-out receive **only their payload**, like the real ones will.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from langgraph.types import interrupt

from agenticsbom.orchestration.errors import finalize_update
from agenticsbom.orchestration.routing import REQUIRED_SECTIONS, Node
from agenticsbom.orchestration.state import item_key
from agenticsbom.runtime.contracts import (
    DecisionType, InventoryFile, RepoInventory, ReviewItem, ReviewKind, RunStatus,
    SourceRawResult,
)
from agenticsbom.schemas import (
    A2Reconciliation, A5Section, AnalysisTarget, FactSheet, ReachabilityFinding,
    RemediationItem, ReportFact, SourceAvailability, VulnerabilityResult,
)
from helpers import finding_kwargs, item_kwargs, make_sbom, make_vuln

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
TARGET = AnalysisTarget(target_type="REPOSITORY", location="C:/projects/demo")


class FakeNodes:
    """Builds the mapping expected by `build_scan_graph`.

    Options let a test shape the run: no vulnerability, an unusable SBOM, a source in
    failure, a narration that needs a second attempt.
    """

    def __init__(
        self,
        *,
        vulnerabilities: int = 1,
        sbom_status: str = "COMPLETE",
        failing_sources: tuple[str, ...] = (),
        review_items: int = 0,
        narration_attempts_needed: int = 1,
        interrupt_on_review: bool = False,
        crash_in: str = "",
        toolbox=None,
    ):
        self.vulnerability_count = vulnerabilities
        self.sbom_status = sbom_status
        self.failing_sources = set(failing_sources)
        self.review_items = review_items
        self.narration_attempts_needed = narration_attempts_needed
        self.interrupt_on_review = interrupt_on_review
        self.crash_in = crash_in
        self.toolbox = toolbox
        self.calls: list[str] = []
        self.payloads: dict[str, list[Mapping[str, Any]]] = {}

    # ----------------------------------------------------------- bookkeeping
    def _record(self, name: str, payload: Any = None) -> None:
        self.calls.append(name)
        self.payloads.setdefault(name, []).append(payload if isinstance(payload, Mapping) else {})
        if name == self.crash_in:
            raise RuntimeError(f"fake node: {name} was asked to fail")

    def count(self, name: str) -> int:
        return self.calls.count(name)

    def ran(self, name: str) -> bool:
        return name in self.calls

    # ------------------------------------------------------------- the vulns
    def _vulns(self) -> list:
        base = make_vuln()
        if self.vulnerability_count <= 1:
            return [base] * self.vulnerability_count
        return [base] + [
            make_vuln(vuln_id=f"CVE-2021-{1000 + i}", cve_id=f"CVE-2021-{1000 + i}")
            for i in range(self.vulnerability_count - 1)
        ]

    def _sbom(self):
        if self.sbom_status == "COMPLETE":
            return make_sbom()
        return make_sbom(status=self.sbom_status,
                         qkw={"limitations": ["fake node: degraded on purpose"]})

    # ---------------------------------------------------------------- agent 1
    def a1_detect(self, state):
        self._record(Node.A1_DETECT)
        inventory = RepoInventory(
            target=TARGET,
            files=[InventoryFile(path="uv.lock", status="PARSED", ecosystem="pypi")],
            n_files_scanned=12,
        )
        return {"inventory": inventory, "a1_choices": [], "run_status": RunStatus.RUNNING,
                "counters": {"files_seen": 12}}

    def a1_choose(self, state):
        self._record(Node.A1_CHOOSE)
        return {"a1_choice_id": "lock_uv"}

    def a1_build(self, state):
        self._record(Node.A1_BUILD)
        return {"sbom": self._sbom()}

    def a1_syft(self, state):
        self._record(Node.A1_SYFT)
        return {}

    # ---------------------------------------------------------------- agent 2
    def a2_plan(self, state):
        self._record(Node.A2_PLAN)
        return {}

    def a2_query_source(self, payload):
        """Reached by Send: receives only its payload."""
        self._record(Node.A2_QUERY_SOURCE, payload)
        source = payload["source"]
        failed = source in self.failing_sources
        advisory_ids = [] if failed or not self.vulnerability_count else [
            vuln.vuln_id for vuln in self._vulns()
        ]
        result = SourceRawResult(
            source=source,
            status="UNAVAILABLE" if failed else "OK",
            queried_at=NOW,
            n_records=len(advisory_ids),
            advisory_ids=advisory_ids,
            api_calls=0 if failed else 1,
            error="fake node: source marked as failing" if failed else None,
        )
        availability = SourceAvailability(
            source=source, status="UNAVAILABLE" if failed else "OK",
            n_calls=0 if failed else 1,
        )
        return {
            "source_results": {source: result},
            "availability": {source: availability},
            "counters": {"api_calls": 0 if failed else 1},
        }

    def a2_merge(self, state):
        self._record(Node.A2_MERGE)
        return {}

    def a2_enrich(self, payload):
        self._record(Node.A2_ENRICH, payload)
        source = payload["source"]
        result = SourceRawResult(source=source, status="OK", queried_at=NOW,
                                 n_records=len(payload.get("cve_ids", [])), api_calls=1)
        return {
            "source_results": {source: result},
            "availability": {source: SourceAvailability(source=source, status="OK", n_calls=1)},
            "counters": {"api_calls": 1},
        }

    def a2_consolidate(self, state):
        self._record(Node.A2_CONSOLIDATE)
        availability = list((state.get("availability") or {}).values())
        if not availability:
            availability = [SourceAvailability(source="OSV", status="SKIPPED")]
        quality = getattr(getattr(state.get("sbom"), "quality", None), "status", None)
        return {"vuln_result": VulnerabilityResult(
            vulnerabilities=self._vulns(),
            availability=availability,
            sbom_quality=quality or "PARTIAL",
        )}

    def a2_reconcile(self, state):
        self._record(Node.A2_RECONCILE)
        return {"a2_issues": A2Reconciliation(issues=[], coverage_notes=["fake run"])}

    # ---------------------------------------------------------------- agent 3
    def a3_analyze_vuln(self, payload):
        self._record(Node.A3_ANALYZE_VULN, payload)
        vuln = payload["vulnerability"]
        finding = ReachabilityFinding(**finding_kwargs(vuln_id=vuln.vuln_id, purl=vuln.purl))
        return {"findings": {payload["key"]: finding}}

    def a3_collect(self, state):
        self._record(Node.A3_COLLECT)
        queue = [
            ReviewItem(item_id=f"x-{i}", kind=ReviewKind.REACHABILITY,
                       vuln_id="CVE-2020-14343", purl="pkg:pypi/pyyaml@5.3",
                       reason="unknown at function level after three attempts",
                       allowed_decisions=[DecisionType.ACKNOWLEDGED])
            for i in range(self.review_items)
        ]
        return {"review_queue": queue}

    # ---------------------------------------------------------------- agent 4
    def a4_plan_vuln(self, payload):
        self._record(Node.A4_PLAN_VULN, payload)
        vuln = payload["vulnerability"]
        item = RemediationItem(**item_kwargs(vuln_id=vuln.vuln_id, purl=vuln.purl))
        return {"remediation_items": {payload["key"]: item}}

    def a4_consolidate(self, state):
        self._record(Node.A4_CONSOLIDATE)
        return {}

    def human_review(self, state):
        """Everything is computed BEFORE interrupt(): after a resume the node body runs
        again from the start, so anything done before must be repeatable."""
        self._record(Node.HUMAN_REVIEW)
        queue = state.get("review_queue") or []
        if self.interrupt_on_review:
            answers = interrupt({"items": [item.item_id for item in queue]})
            return {"human_decisions": dict(answers or {})}
        return {"human_decisions": {item.item_id: "ACKNOWLEDGED" for item in queue}}

    # ---------------------------------------------------------------- agent 5
    def a5_facts(self, state):
        self._record(Node.A5_FACTS)
        vulns = getattr(state.get("vuln_result"), "vulnerabilities", [])
        components = getattr(getattr(state.get("sbom"), "quality", None), "n_components", 0)
        sheet = FactSheet(facts=[
            ReportFact(fact_id="n_vulns", label="Vulnérabilités détectées",
                       value_type="COUNT", value=len(vulns),
                       source_ref="a2_consolidate.vuln_result.vulnerabilities"),
            ReportFact(fact_id="n_components", label="Composants",
                       value_type="COUNT", value=components,
                       source_ref="a1_build.sbom.quality.n_components"),
        ])
        return {"fact_sheet": sheet}

    def a5_narrate(self, state):
        """Writes nothing useful on the first attempts when the test asks for a retry,
        so the narration loop of `route_after_a5` can be exercised."""
        self._record(Node.A5_NARRATE)
        attempt = self.count(Node.A5_NARRATE)
        update: dict[str, Any] = {"counters": {"a5_narrate_attempts": 1}}
        if self.toolbox is not None and getattr(state.get("run_config"), "uses_llm", False):
            answer = self.toolbox.llm.complete_json("a5_report_narrator", {})
            update["counters"]["llm_calls"] = 1
            if not answer.usable:  # deterministic fallback: the normal path
                update["counters"]["llm_fallbacks"] = 1
        if attempt >= self.narration_attempts_needed:
            update["sections"] = {
                name: A5Section(section_id=name, text_fr="Texte de gabarit.",
                                generated_by="TEMPLATE")
                for name in REQUIRED_SECTIONS
            }
        return update

    def a5_validate(self, state):
        self._record(Node.A5_VALIDATE)
        return {}

    def a5_export(self, state):
        self._record(Node.A5_EXPORT)
        return {"report_paths": {"json": "memory://scan.json"}}

    # --------------------------------------------------------------- the end
    def finalize(self, state):
        """Uses the real rule of task E6-05, not a fake one: the integration test must
        exercise the production decision, not a copy of it."""
        self._record(Node.FINALIZE)
        return finalize_update(state)

    # ------------------------------------------------------------------ build
    def mapping(self) -> dict[str, Any]:
        return {
            Node.A1_DETECT: self.a1_detect,
            Node.A1_CHOOSE: self.a1_choose,
            Node.A1_BUILD: self.a1_build,
            Node.A1_SYFT: self.a1_syft,
            Node.A2_PLAN: self.a2_plan,
            Node.A2_QUERY_SOURCE: self.a2_query_source,
            Node.A2_MERGE: self.a2_merge,
            Node.A2_ENRICH: self.a2_enrich,
            Node.A2_CONSOLIDATE: self.a2_consolidate,
            Node.A2_RECONCILE: self.a2_reconcile,
            Node.A3_ANALYZE_VULN: self.a3_analyze_vuln,
            Node.A3_COLLECT: self.a3_collect,
            Node.A4_PLAN_VULN: self.a4_plan_vuln,
            Node.A4_CONSOLIDATE: self.a4_consolidate,
            Node.HUMAN_REVIEW: self.human_review,
            Node.A5_FACTS: self.a5_facts,
            Node.A5_NARRATE: self.a5_narrate,
            Node.A5_VALIDATE: self.a5_validate,
            Node.A5_EXPORT: self.a5_export,
            Node.FINALIZE: self.finalize,
        }


__all__ = ["FakeNodes", "NOW", "TARGET"]
