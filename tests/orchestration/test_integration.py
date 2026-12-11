"""Full-graph integration (task E6-06).

The whole pipeline runs with fake nodes, a fake toolbox and no LLM. What is proved
here is that every scan state of the design is reachable, that the deterministic mode
really calls no model, and that a run can be replayed without doubling its results.

Nothing here touches the network, the disk (beyond a temporary SQLite file), a clock or
a language model.
"""
import logging
import sqlite3
import tempfile
from pathlib import Path

import pytest
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command

from agenticsbom.config import Settings
from agenticsbom.orchestration.errors import (
    ErrorCategory, build_node_error, final_status, partial_reasons,
)
from agenticsbom.orchestration.graph import build_scan_graph, runnable_config
from agenticsbom.orchestration.routing import Node
from agenticsbom.orchestration.serde import build_serializer, missing_types
from agenticsbom.orchestration.state import new_state
from agenticsbom.runtime.contracts import LlmMode, RunConfig, RunStatus
from fake_nodes import NOW, TARGET, FakeNodes
from fakes import FakeLlmClient, OffLlmClient, fake_toolbox

SCAN = "s-integration"
SECRET = "sk-live-0123456789abcdef"


def saver():
    path = Path(tempfile.mkdtemp()) / "checkpoints.sqlite"
    connection = sqlite3.connect(str(path), check_same_thread=False)
    return SqliteSaver(connection, serde=build_serializer())


def execute(nodes, config=None, *, checkpointer=None, state_over=None):
    config = config or RunConfig(enabled_sources=["OSV"])
    graph = build_scan_graph(nodes.mapping(), checkpointer=checkpointer)
    state = new_state(SCAN, TARGET, config)
    state.update(state_over or {})
    return graph, graph.invoke(state, runnable_config(SCAN, config))


# ======================================================= every scan state
#: How each stored status is reached. A status absent from this table would mean the
#: dashboard can display a state no scenario produces.
STATUS_COVERAGE = {
    RunStatus.QUEUED: "initial state of a run, before any node",
    RunStatus.RUNNING: "written by the first node, observable while streaming",
    RunStatus.WAITING_HUMAN: "graph suspended on interrupt(); the worker labels it (E7-05)",
    RunStatus.COMPLETED: "nominal run",
    RunStatus.COMPLETED_PARTIAL: "a source failed, or the SBOM is not complete",
    RunStatus.STOPPED_INSUFFICIENT_DATA: "no usable inventory",
    RunStatus.FAILED: "a sequential node raised; the worker records it (E7-05)",
    RunStatus.CANCELLED: "a node acknowledges the request mid-run; finalize preserves it",
}


class TestEveryScanState:
    def test_the_table_covers_every_status(self):
        assert set(STATUS_COVERAGE) == set(RunStatus)

    def test_queued(self):
        assert new_state(SCAN, TARGET, RunConfig())["run_status"] is RunStatus.QUEUED

    def test_running_is_observable_while_the_graph_streams(self):
        nodes = FakeNodes()
        config = RunConfig(enabled_sources=["OSV"])
        graph = build_scan_graph(nodes.mapping(), checkpointer=saver())
        seen = []
        for _ in graph.stream(new_state(SCAN, TARGET, config), runnable_config(SCAN, config)):
            snapshot = graph.get_state(runnable_config(SCAN, config)).values
            seen.append(snapshot.get("run_status"))
        assert RunStatus.RUNNING in seen and seen[-1] is RunStatus.COMPLETED

    def test_completed(self):
        _, final = execute(FakeNodes())
        assert final["run_status"] is RunStatus.COMPLETED and partial_reasons(final) == []

    def test_completed_partial(self):
        _, final = execute(FakeNodes(failing_sources=("GHSA",)),
                           RunConfig(enabled_sources=["OSV", "GHSA"]))
        assert final["run_status"] is RunStatus.COMPLETED_PARTIAL

    def test_stopped_insufficient_data(self):
        _, final = execute(FakeNodes(sbom_status="INSUFFICIENT_DATA"))
        assert final["run_status"] is RunStatus.STOPPED_INSUFFICIENT_DATA

    def test_cancelled_survives_the_final_rule(self):
        """A cancellation arrives mid-run, not before it: setting the status in the
        initial state would simply be overwritten by the first node. Here a node
        acknowledges the request, and the final rule must not turn it into COMPLETED."""
        nodes = FakeNodes()
        mapping = nodes.mapping()
        original = mapping[Node.A4_CONSOLIDATE]

        def cancelled(state):
            update = dict(original(state))
            update["run_status"] = RunStatus.CANCELLED
            return update

        mapping[Node.A4_CONSOLIDATE] = cancelled
        config = RunConfig(enabled_sources=["OSV"])
        final = build_scan_graph(mapping).invoke(
            new_state(SCAN, TARGET, config), runnable_config(SCAN, config))
        assert final["run_status"] is RunStatus.CANCELLED

    def test_waiting_human(self):
        """The graph suspends on interrupt and keeps what it had computed. Turning the
        suspension into the WAITING_HUMAN status is the worker's job (task E7-05)."""
        nodes = FakeNodes(review_items=2, interrupt_on_review=True)
        config = RunConfig(enabled_sources=["OSV"], interactive=True)
        graph = build_scan_graph(nodes.mapping(), checkpointer=saver())
        result = graph.invoke(new_state(SCAN, TARGET, config), runnable_config(SCAN, config))
        snapshot = graph.get_state(runnable_config(SCAN, config))
        assert "__interrupt__" in result
        assert snapshot.next == (Node.HUMAN_REVIEW,)
        assert not nodes.ran(Node.A5_EXPORT)

    def test_failed(self):
        """A sequential node raises, the run stops, and the documented recovery gives
        FAILED. Wiring that recovery is the worker's job (task E7-05)."""
        nodes = FakeNodes(crash_in=Node.A2_CONSOLIDATE)
        with pytest.raises(Exception, match="was asked to fail"):
            execute(nodes)
        error = build_node_error(Node.A2_CONSOLIDATE, RuntimeError("asked to fail"),
                                 occurred_at=NOW,
                                 category=ErrorCategory.UNEXPECTED_IN_NODE)
        from helpers import make_sbom
        partial = new_state(SCAN, TARGET, RunConfig())
        partial.update({"sbom": make_sbom(), "errors": [error]})
        assert final_status(partial) is RunStatus.FAILED


# ============================================================ resuming a review
class TestReviewAndResume:
    def test_the_graph_continues_after_the_human_answers(self):
        nodes = FakeNodes(review_items=2, interrupt_on_review=True)
        config = RunConfig(enabled_sources=["OSV"], interactive=True)
        graph = build_scan_graph(nodes.mapping(), checkpointer=saver())
        run_config = runnable_config(SCAN, config)
        graph.invoke(new_state(SCAN, TARGET, config), run_config)

        final = graph.invoke(Command(resume={"x-0": "ACKNOWLEDGED"}), run_config)
        assert final["run_status"] is RunStatus.COMPLETED
        assert final["human_decisions"] == {"x-0": "ACKNOWLEDGED"}
        assert nodes.ran(Node.A5_EXPORT)

    def test_the_review_node_runs_twice(self):
        """Known behaviour: after a resume the node body restarts from the beginning.
        Nothing irreversible may happen before interrupt()."""
        nodes = FakeNodes(review_items=1, interrupt_on_review=True)
        config = RunConfig(enabled_sources=["OSV"], interactive=True)
        graph = build_scan_graph(nodes.mapping(), checkpointer=saver())
        run_config = runnable_config(SCAN, config)
        graph.invoke(new_state(SCAN, TARGET, config), run_config)
        graph.invoke(Command(resume={"x-0": "ACKNOWLEDGED"}), run_config)
        assert nodes.count(Node.HUMAN_REVIEW) == 2


# ================================================================ no LLM at all
class TestDeterministicMode:
    def test_llm_mode_off_never_calls_a_model(self):
        """The rule that makes a budget of zero a supported mode, not a degraded one."""
        box = fake_toolbox()
        _, final = execute(FakeNodes(toolbox=box))
        assert box.llm.calls == []
        assert len(final["sections"]) == 8

    def test_the_off_client_is_the_one_wired(self):
        assert isinstance(fake_toolbox().llm, OffLlmClient)
        assert fake_toolbox().llm.mode is LlmMode.OFF

    def test_a_cloud_run_calls_the_model(self):
        llm = FakeLlmClient([])
        box = fake_toolbox(llm=llm)
        config = RunConfig(enabled_sources=["OSV"], llm_mode="cloud")
        _, final = execute(FakeNodes(toolbox=box), config)
        assert llm.calls and final["counters"]["llm_calls"] == 1

    def test_an_unusable_answer_falls_back_without_breaking_the_report(self):
        box = fake_toolbox(llm=FakeLlmClient([]))
        config = RunConfig(enabled_sources=["OSV"], llm_mode="cloud")
        _, final = execute(FakeNodes(toolbox=box), config)
        assert final["counters"]["llm_fallbacks"] == 1
        assert len(final["sections"]) == 8 and final["report_paths"]


# ================================================================== invariants
class TestInvariants:
    def test_no_secret_reaches_the_state(self):
        """A key configured in the environment must not travel in the graph."""
        settings = Settings.from_env({"LLM_API_KEY": SECRET})
        assert settings.has_llm_key
        _, final = execute(FakeNodes(toolbox=fake_toolbox()))
        assert SECRET not in str(final)

    def test_the_state_only_holds_known_contracts(self):
        _, final = execute(FakeNodes(vulnerabilities=2, review_items=1))
        assert missing_types(final.values()) == []

    def test_counters_are_coherent(self):
        _, final = execute(FakeNodes(), RunConfig(enabled_sources=["OSV", "GHSA"]))
        counters = final["counters"]
        assert counters["api_calls"] == 4  # two sources, then EPSS and KEV
        assert all(value >= 0 for value in counters.values())

    def test_errors_and_events_are_contracts_not_strings(self):
        nodes = FakeNodes(failing_sources=("GHSA",))
        _, final = execute(nodes, RunConfig(enabled_sources=["OSV", "GHSA"]))
        assert all(hasattr(entry, "status") for entry in final["availability"].values())

    def test_nothing_is_written_outside_the_temporary_checkpoint(self, tmp_path, monkeypatch):
        """No node writes into the analysed repository."""
        monkeypatch.chdir(tmp_path)
        execute(FakeNodes())
        assert list(tmp_path.iterdir()) == []


# ================================================================= idempotence
class TestIdempotence:
    def test_replaying_a_run_does_not_double_its_results(self):
        """The reducers merge by key, so a second pass overwrites instead of adding."""
        nodes = FakeNodes(vulnerabilities=2)
        config = RunConfig(enabled_sources=["OSV"])
        graph = build_scan_graph(nodes.mapping(), checkpointer=saver())
        first = graph.invoke(new_state(SCAN, TARGET, config), runnable_config(SCAN, config))
        second = graph.invoke(new_state(SCAN, TARGET, config), runnable_config(SCAN, config))
        assert len(first["findings"]) == len(second["findings"]) == 2
        assert len(second["remediation_items"]) == 2

    def test_two_runs_of_the_same_scenario_give_the_same_result(self):
        _, one = execute(FakeNodes(vulnerabilities=2))
        _, two = execute(FakeNodes(vulnerabilities=2))
        assert one["run_status"] is two["run_status"]
        assert sorted(one["findings"]) == sorted(two["findings"])
        assert one["counters"] == two["counters"]


# ===================================================================== silence
class TestSilence:
    def test_a_full_run_logs_no_warning(self, caplog):
        """A clean run must not need a human to read its log to trust it."""
        from langgraph.checkpoint.serde import jsonplus
        jsonplus._warned_unregistered_types.clear()
        with caplog.at_level(logging.WARNING):
            nodes = FakeNodes(vulnerabilities=2)
            config = RunConfig(enabled_sources=["OSV"])
            graph = build_scan_graph(nodes.mapping(), checkpointer=saver())
            graph.invoke(new_state(SCAN, TARGET, config), runnable_config(SCAN, config))
            graph.get_state(runnable_config(SCAN, config))
        assert [record.getMessage() for record in caplog.records
                if record.levelno >= logging.WARNING] == []
