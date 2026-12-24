"""Graph tests (task E6-03): the structure, and the paths through it.

Everything here runs the real LangGraph engine with fake nodes: no network, no LLM, no
file, no clock. What is checked is the wiring, not the analysis.
"""
import pytest

from agenticsbom.orchestration.graph import (
    DEFAULT_RECURSION_LIMIT, NODE_NAMES, build_scan_graph, runnable_config,
)
from agenticsbom.orchestration.routing import Node
from agenticsbom.orchestration.state import new_state
from agenticsbom.runtime.contracts import RunConfig, RunStatus
from fake_nodes import TARGET, FakeNodes

SCAN = "s-0001"


def run(nodes, run_config=None, **state_over):
    config = run_config or RunConfig(enabled_sources=["OSV"])
    graph = build_scan_graph(nodes.mapping())
    state = new_state(SCAN, TARGET, config)
    state.update(state_over)
    return graph.invoke(state, runnable_config(SCAN, config))


# =================================================================== building
class TestBuilding:
    def test_the_graph_has_twenty_nodes(self):
        assert len(NODE_NAMES) == 20 and len(set(NODE_NAMES)) == 20

    def test_syft_is_skipped_by_default(self):
        nodes = FakeNodes()
        run(nodes)

        assert not nodes.ran(Node.A1_SYFT)


    def test_syft_runs_when_enabled(self):
        nodes = FakeNodes()
        run(nodes, use_syft=True)

        assert nodes.ran(Node.A1_SYFT)
        assert nodes.ran(Node.A2_PLAN)

    def test_a_missing_node_is_refused_loudly(self):
        mapping = FakeNodes().mapping()
        del mapping[Node.A5_EXPORT]
        with pytest.raises(ValueError, match="missing node implementation"):
            build_scan_graph(mapping)

    def test_an_unknown_node_is_refused(self):
        mapping = FakeNodes().mapping()
        mapping["a6_invent"] = lambda state: {}
        with pytest.raises(ValueError, match="unknown node name"):
            build_scan_graph(mapping)

    def test_every_declared_node_is_in_the_compiled_graph(self):
        drawn = set(build_scan_graph(FakeNodes().mapping()).get_graph().nodes)
        assert set(NODE_NAMES) <= drawn


# ================================================================ nominal run
class TestNominalRun:
    def test_the_run_completes(self):
        nodes = FakeNodes()
        assert run(nodes)["run_status"] is RunStatus.COMPLETED

    def test_every_node_of_the_happy_path_runs(self):
        nodes = FakeNodes()
        run(nodes)
        for node in (Node.A1_DETECT, Node.A1_BUILD, Node.A2_QUERY_SOURCE, Node.A2_MERGE,
                     Node.A2_CONSOLIDATE, Node.A3_ANALYZE_VULN, Node.A3_COLLECT,
                     Node.A4_PLAN_VULN, Node.A5_FACTS, Node.A5_EXPORT, Node.FINALIZE):
            assert nodes.ran(node), f"{node} did not run"

    def test_the_report_is_produced(self):
        final = run(FakeNodes())
        assert final["report_paths"] and len(final["sections"]) == 8

    def test_results_are_keyed_not_listed(self):
        """Two vulnerabilities give two entries, not four."""
        final = run(FakeNodes(vulnerabilities=2))
        assert len(final["findings"]) == 2 and len(final["remediation_items"]) == 2


# =================================================================== fan-out
class TestFanOut:
    def test_one_task_per_source(self):
        nodes = FakeNodes()
        run(nodes, RunConfig(enabled_sources=["OSV", "GHSA", "GRYPE"]))
        assert nodes.count(Node.A2_QUERY_SOURCE) == 3

    def test_one_task_per_vulnerability(self):
        nodes = FakeNodes(vulnerabilities=3)
        run(nodes)
        assert nodes.count(Node.A3_ANALYZE_VULN) == 3
        assert nodes.count(Node.A4_PLAN_VULN) == 3

    def test_counters_add_up_across_parallel_tasks(self):
        final = run(FakeNodes(), RunConfig(enabled_sources=["OSV", "GHSA"]))
        assert final["counters"]["api_calls"] == 2 + 2  # two sources, EPSS and KEV

    def test_a_task_receives_only_its_payload(self):
        """The constraint of Send: the node cannot read the whole state."""
        nodes = FakeNodes()
        run(nodes)
        payload = nodes.payloads[Node.A2_QUERY_SOURCE][0]
        assert "source" in payload and "purls" in payload
        assert "sbom" not in payload and "findings" not in payload

    def test_a_failing_source_does_not_stop_the_others(self):
        nodes = FakeNodes(failing_sources=("GHSA",))
        final = run(nodes, RunConfig(enabled_sources=["OSV", "GHSA"]))
        assert nodes.count(Node.A2_QUERY_SOURCE) == 2
        assert final["run_status"] is RunStatus.COMPLETED_PARTIAL


# ======================================================= the empty fan-out
class TestEmptyFanOut:
    """The trap of step 7: with nothing to send, the join node must still run."""

    def test_no_source_enabled_still_reaches_the_merge_node(self):
        nodes = FakeNodes(vulnerabilities=0)
        final = run(nodes, RunConfig(enabled_sources=[]))
        assert not nodes.ran(Node.A2_QUERY_SOURCE)
        assert nodes.ran(Node.A2_MERGE), "the join node was skipped: the trap is back"
        assert nodes.ran(Node.FINALIZE)

    def test_no_cve_still_reaches_the_consolidation_node(self):
        nodes = FakeNodes(vulnerabilities=0)
        run(nodes, RunConfig(enabled_sources=["OSV"]))
        assert not nodes.ran(Node.A2_ENRICH)
        assert nodes.ran(Node.A2_CONSOLIDATE)

    def test_no_vulnerability_still_produces_a_report(self):
        nodes = FakeNodes(vulnerabilities=0)
        final = run(nodes)
        assert not nodes.ran(Node.A3_ANALYZE_VULN)
        assert nodes.ran(Node.A5_FACTS) and final["report_paths"]


# ================================================================ stop paths
class TestStopPaths:
    def test_insufficient_data_stops_before_agent_2(self):
        nodes = FakeNodes(sbom_status="INSUFFICIENT_DATA")
        final = run(nodes)
        assert not nodes.ran(Node.A2_PLAN)
        assert final["run_status"] is RunStatus.STOPPED_INSUFFICIENT_DATA

    @pytest.mark.parametrize("stage, first_skipped", [
        ("a1", Node.A2_PLAN),
        ("a2", Node.A3_ANALYZE_VULN),
        ("a3", Node.A4_PLAN_VULN),
        ("a4", Node.A5_FACTS),
    ])
    def test_stop_after_each_stage(self, stage, first_skipped):
        nodes = FakeNodes()
        config = RunConfig(enabled_sources=["OSV"], stop_after=stage)
        final = run(nodes, config)
        assert not nodes.ran(first_skipped)
        assert nodes.ran(Node.FINALIZE) and final["run_status"] is not None

    def test_stop_after_a2_is_the_detection_only_configuration(self):
        """Used by the evaluation to compare with Grype alone."""
        nodes = FakeNodes()
        final = run(nodes, RunConfig(enabled_sources=["OSV"], stop_after="a2"))
        assert final["vuln_result"] is not None
        assert not nodes.ran(Node.A3_ANALYZE_VULN)


# ============================================================== human review
class TestHumanReview:
    def test_non_interactive_never_interrupts(self):
        nodes = FakeNodes(review_items=2)
        final = run(nodes)
        assert not nodes.ran(Node.HUMAN_REVIEW)
        assert len(final["review_queue"]) == 2  # pending, not lost
        assert final["run_status"] is RunStatus.COMPLETED

    def test_interactive_with_items_goes_through_review(self):
        nodes = FakeNodes(review_items=1)
        run(nodes, RunConfig(enabled_sources=["OSV"], interactive=True))
        assert nodes.ran(Node.HUMAN_REVIEW)

    def test_interactive_without_items_skips_review(self):
        nodes = FakeNodes(review_items=0)
        run(nodes, RunConfig(enabled_sources=["OSV"], interactive=True))
        assert not nodes.ran(Node.HUMAN_REVIEW)


# ============================================================ narration loop
class TestNarrationLoop:
    def test_a_second_attempt_is_made(self):
        nodes = FakeNodes(narration_attempts_needed=2)
        final = run(nodes)
        assert nodes.count(Node.A5_NARRATE) == 2
        assert final["counters"]["a5_narrate_attempts"] == 2

    def test_the_export_happens_even_when_the_narration_never_succeeds(self):
        """A missing section is replaced by its template; it never blocks the report."""
        nodes = FakeNodes(narration_attempts_needed=99)
        final = run(nodes)
        assert nodes.count(Node.A5_NARRATE) == 2  # the cap
        assert nodes.ran(Node.A5_EXPORT) and final["run_status"] is not None

    def test_the_loop_cannot_run_forever(self):
        nodes = FakeNodes(narration_attempts_needed=99)
        run(nodes)
        assert nodes.count(Node.A5_NARRATE) <= 2


# ============================================================ configuration
class TestRunnableConfig:
    def test_the_thread_is_the_scan(self):
        """So a checkpoint belongs to one scan and a resume finds it again."""
        assert runnable_config("s-7", RunConfig())["configurable"]["thread_id"] == "s-7"

    def test_concurrency_comes_from_the_run_config(self):
        config = RunConfig(max_concurrency=2)
        assert runnable_config("s-7", config)["max_concurrency"] == 2

    def test_recursion_limit_is_a_safety_net(self):
        assert runnable_config("s-7", RunConfig())["recursion_limit"] == DEFAULT_RECURSION_LIMIT
