"""Failure handling and final status tests (task E6-05).

Two guarantees are checked here: one crashing task does not take the others down, and
the final status is computed by a rule rather than guessed.
"""
from datetime import datetime, timezone

import pytest

from agenticsbom.orchestration.errors import (
    ANALYSIS_ERROR, PartialReason, build_node_error, final_status, finalize_update,
    isolated_node, partial_reasons, sequential_node, unknown_finding,
)
from agenticsbom.orchestration.graph import build_scan_graph, runnable_config
from agenticsbom.orchestration.state import item_key, new_state
from agenticsbom.runtime.contracts import ErrorCategory, RunConfig, RunStatus
from agenticsbom.schemas import ReachabilityStatus, SourceAvailability
from agenticsbom.security.secrets import SecretRegistry
from fake_nodes import NOW, TARGET, FakeNodes
from helpers import make_sbom

KEY = "CVE-2020-14343|pkg:pypi/pyyaml@5.3"
PAYLOAD = {"key": KEY, "vuln_id": "CVE-2020-14343", "purl": "pkg:pypi/pyyaml@5.3"}
SECRET = "sk-live-0123456789abcdef"


class FixedClock:
    def now(self):
        return NOW


def state(**over):
    base = new_state("s-1", TARGET, over.pop("run_config", RunConfig()))
    base.update(over)
    return base


def availability(**statuses):
    return {name: SourceAvailability(source=name, status=status)
            for name, status in statuses.items()}


# ================================================================ node errors
class TestBuildNodeError:
    def test_the_exception_becomes_a_contract(self):
        error = build_node_error("a3_analyze_vuln", ValueError("boom"), occurred_at=NOW)
        assert error.exception_type == "ValueError" and error.message == "boom"
        assert error.severity.value == "ERROR"

    def test_the_task_context_is_kept(self):
        error = build_node_error("a3", RuntimeError("x"), occurred_at=NOW, payload=PAYLOAD)
        assert error.vuln_id == "CVE-2020-14343" and error.purl.startswith("pkg:")

    def test_a_secret_in_the_message_is_redacted(self):
        """An HTTP error often quotes the URL, key included."""
        exc = ConnectionError(f"GET https://api/x?apiKey={SECRET} failed")
        error = build_node_error("a2", exc, occurred_at=NOW,
                                 secrets=SecretRegistry([SECRET]))
        assert SECRET not in error.message

    def test_an_empty_message_falls_back_to_the_class_name(self):
        assert build_node_error("a2", TimeoutError(), occurred_at=NOW).message == "TimeoutError"


# ============================================================ isolated nodes
class TestIsolatedNode:
    def test_a_working_node_is_untouched(self):
        wrapped = isolated_node(lambda payload: {"findings": {"k": 1}},
                                node="a3", clock=FixedClock())
        assert wrapped(PAYLOAD) == {"findings": {"k": 1}}

    def test_a_crash_becomes_an_error_not_an_exception(self):
        def boom(payload):
            raise ValueError("the parser gave up")

        update = isolated_node(boom, node="a3_analyze_vuln", clock=FixedClock())(PAYLOAD)
        assert len(update["errors"]) == 1
        assert update["errors"][0].category is ErrorCategory.UNEXPECTED_IN_PARALLEL_TASK

    def test_the_fallback_fills_the_hole(self):
        def boom(payload):
            raise ValueError("the parser gave up")

        wrapped = isolated_node(boom, node="a3", clock=FixedClock(), fallback=unknown_finding)
        update = wrapped(PAYLOAD)
        assert update["findings"][KEY].status is ReachabilityStatus.UNKNOWN

    def test_a_crash_never_returns_nothing(self):
        """A silent hole in the results would later be read as 'no finding'."""
        wrapped = isolated_node(lambda p: 1 / 0, node="a3", clock=FixedClock())
        assert wrapped(PAYLOAD) != {}

    def test_the_wrapper_keeps_the_function_name(self):
        def a3_analyze_vuln(payload):
            return {}

        assert isolated_node(a3_analyze_vuln, node="a3",
                             clock=FixedClock()).__name__ == "a3_analyze_vuln"


# ========================================================= the honest fallback
class TestUnknownFinding:
    def finding(self):
        error = build_node_error("a3", ValueError("parser crashed"), occurred_at=NOW,
                                 payload=PAYLOAD)
        return unknown_finding(PAYLOAD, error)["findings"][KEY]

    def test_the_status_is_unknown(self):
        assert self.finding().status is ReachabilityStatus.UNKNOWN

    def test_it_is_never_not_demonstrated(self):
        """Nothing was analysed, so nothing can be said about the absence of a path."""
        assert self.finding().status is not ReachabilityStatus.NOT_DEMONSTRATED

    def test_the_reason_is_written_down(self):
        limitations = self.finding().limitations
        assert limitations and limitations[0].startswith(ANALYSIS_ERROR)
        assert "parser crashed" in limitations[0]

    def test_the_confidence_is_low_and_justified(self):
        finding = self.finding()
        assert finding.confidence == "LOW" and len(finding.confidence_justification) > 10


# =========================================================== sequential nodes
class TestSequentialNode:
    def test_the_failure_propagates(self):
        """A stage that did not run must not be followed by stages pretending it did."""
        def boom(state):
            raise RuntimeError("bug in a2_consolidate")

        with pytest.raises(RuntimeError, match="bug in a2_consolidate"):
            sequential_node(boom, node="a2_consolidate")(state())

    def test_it_is_marked_as_propagating(self):
        wrapped = sequential_node(lambda s: {}, node="a1_build")
        assert wrapped.propagates_failures is True


# ============================================================ partial reasons
class TestPartialReasons:
    def test_a_complete_run_has_no_reason(self):
        clean = state(sbom=make_sbom(), availability=availability(OSV="OK"))
        assert partial_reasons(clean) == []

    def test_a_failing_source(self):
        degraded = state(sbom=make_sbom(), availability=availability(OSV="OK", NVD="UNAVAILABLE"))
        assert PartialReason.SOURCE_FAILED in partial_reasons(degraded)

    @pytest.mark.parametrize("status", ["RATE_LIMITED", "PARTIAL", "SKIPPED"])
    def test_any_source_status_other_than_ok_counts(self, status):
        degraded = state(sbom=make_sbom(), availability=availability(OSV=status))
        assert PartialReason.SOURCE_FAILED in partial_reasons(degraded)

    def test_a_sbom_that_is_not_complete(self):
        partial = make_sbom(status="PARTIAL", qkw={"limitations": ["versions inconnues"]})
        assert PartialReason.SBOM_NOT_COMPLETE in partial_reasons(state(sbom=partial))

    def test_a_node_error(self):
        error = build_node_error("a3", ValueError("x"), occurred_at=NOW)
        degraded = state(sbom=make_sbom(), errors=[error])
        assert PartialReason.NODE_ERROR in partial_reasons(degraded)

    def test_an_unknown_caused_by_an_error(self):
        error = build_node_error("a3", ValueError("x"), occurred_at=NOW, payload=PAYLOAD)
        findings = unknown_finding(PAYLOAD, error)["findings"]
        degraded = state(sbom=make_sbom(), findings=findings)
        assert PartialReason.UNKNOWN_FROM_ERROR in partial_reasons(degraded)

    def test_an_ordinary_unknown_is_not_a_reason(self):
        """Most unknowns come from missing data, not from a failure."""
        from agenticsbom.schemas import ReachabilityFinding
        from helpers import finding_kwargs
        findings = {KEY: ReachabilityFinding(**finding_kwargs())}
        assert PartialReason.UNKNOWN_FROM_ERROR not in partial_reasons(
            state(sbom=make_sbom(), findings=findings))

    def test_reasons_accumulate(self):
        error = build_node_error("a3", ValueError("x"), occurred_at=NOW)
        degraded = state(sbom=make_sbom(status="PARTIAL", qkw={"limitations": ["x"]}),
                         availability=availability(NVD="UNAVAILABLE"), errors=[error])
        assert len(partial_reasons(degraded)) == 3


# ============================================================== final status
class TestFinalStatus:
    def test_a_clean_run_is_completed(self):
        clean = state(sbom=make_sbom(), availability=availability(OSV="OK"))
        assert final_status(clean) is RunStatus.COMPLETED

    def test_any_reason_makes_it_partial(self):
        degraded = state(sbom=make_sbom(), availability=availability(OSV="RATE_LIMITED"))
        assert final_status(degraded) is RunStatus.COMPLETED_PARTIAL

    def test_no_sbom_is_insufficient_data(self):
        assert final_status(state()) is RunStatus.STOPPED_INSUFFICIENT_DATA

    def test_an_unusable_sbom_is_insufficient_data_not_partial(self):
        empty = make_sbom(status="INSUFFICIENT_DATA", qkw={"limitations": ["aucun fichier"]})
        assert final_status(state(sbom=empty)) is RunStatus.STOPPED_INSUFFICIENT_DATA

    def test_a_sequential_failure_is_a_failure(self):
        """Even with partial results: a stage that did not run invalidates the rest."""
        error = build_node_error("a2_consolidate", RuntimeError("bug"), occurred_at=NOW,
                                 category=ErrorCategory.UNEXPECTED_IN_NODE)
        assert final_status(state(sbom=make_sbom(), errors=[error])) is RunStatus.FAILED

    def test_a_parallel_failure_is_only_partial(self):
        error = build_node_error("a3", ValueError("x"), occurred_at=NOW)
        assert final_status(state(sbom=make_sbom(), errors=[error])) is RunStatus.COMPLETED_PARTIAL

    def test_a_cancelled_run_stays_cancelled(self):
        cancelled = state(sbom=make_sbom(), run_status=RunStatus.CANCELLED)
        assert final_status(cancelled) is RunStatus.CANCELLED

    def test_the_update_carries_the_status(self):
        clean = state(sbom=make_sbom(), availability=availability(OSV="OK"))
        assert finalize_update(clean)["run_status"] is RunStatus.COMPLETED

    def test_the_update_counts_the_reasons_when_partial(self):
        degraded = state(sbom=make_sbom(), availability=availability(OSV="UNAVAILABLE"))
        assert finalize_update(degraded)["counters"]["partial_reasons"] == 1


# ====================================================== inside the real graph
class TestInsideTheGraph:
    """The guarantee that matters: one crashing task, the others finish."""

    def run_with_one_crashing_analysis(self, total=3):
        nodes = FakeNodes(vulnerabilities=total)
        original = nodes.a3_analyze_vuln
        clock = FixedClock()

        def flaky(payload):
            if payload["vuln_id"].endswith("1001"):
                raise ValueError("the parser gave up on this advisory")
            return original(payload)

        mapping = nodes.mapping()
        mapping["a3_analyze_vuln"] = isolated_node(
            flaky, node="a3_analyze_vuln", clock=clock, fallback=unknown_finding)
        config = RunConfig(enabled_sources=["OSV"])
        graph = build_scan_graph(mapping)
        final = graph.invoke(new_state("s-1", TARGET, config), runnable_config("s-1", config))
        return nodes, final

    def test_the_other_analyses_still_finish(self):
        nodes, final = self.run_with_one_crashing_analysis(total=3)
        assert len(final["findings"]) == 3

    def test_the_failure_is_recorded(self):
        _, final = self.run_with_one_crashing_analysis()
        assert len(final["errors"]) == 1
        assert final["errors"][0].vuln_id == "CVE-2021-1001"

    def test_the_crashed_one_is_unknown_with_its_reason(self):
        _, final = self.run_with_one_crashing_analysis()
        crashed = final["findings"][item_key("CVE-2021-1001", "pkg:pypi/pyyaml@5.3")]
        assert crashed.status is ReachabilityStatus.UNKNOWN
        assert crashed.limitations[0].startswith(ANALYSIS_ERROR)

    def test_the_run_reaches_the_end(self):
        nodes, final = self.run_with_one_crashing_analysis()
        assert nodes.ran("a5_export") and final["report_paths"]

    def test_the_rule_applied_to_that_run_gives_partial(self):
        _, final = self.run_with_one_crashing_analysis()
        assert final_status(final) is RunStatus.COMPLETED_PARTIAL
        assert PartialReason.NODE_ERROR in partial_reasons(final)
        assert PartialReason.UNKNOWN_FROM_ERROR in partial_reasons(final)
