"""Checkpoint serializer tests (task E6-04).

The decisive test is `test_strict_without_the_allow_list_returns_a_plain_dict`: it
shows what the allow-list protects against, measured on this machine rather than
assumed from the design.
"""
import logging
import sqlite3
import tempfile
from pathlib import Path

from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.checkpoint.sqlite import SqliteSaver

from agenticsbom.orchestration.graph import build_scan_graph, runnable_config
from agenticsbom.orchestration.serde import (
    CONTRACT_MODULES, build_serializer, contract_types, missing_types,
)
from agenticsbom.orchestration.state import ScanState, new_state
from agenticsbom.runtime.contracts import RunConfig, RunStatus, SourceRawResult
from agenticsbom.schemas import AnalysisTarget, ReachabilityFinding, Vulnerability
from fake_nodes import TARGET, FakeNodes

SCAN = "s-serde"


def saver_with(serde=None):
    """A checkpointer on a real SQLite file in a temporary directory."""
    path = Path(tempfile.mkdtemp()) / "checkpoints.sqlite"
    connection = sqlite3.connect(str(path), check_same_thread=False)
    return SqliteSaver(connection, serde=serde)


# ============================================================== the allow-list
class TestAllowList:
    def test_it_is_generated_not_written(self):
        """Every public class of the contract modules is in it, automatically."""
        names = {name for _, name in contract_types()}
        for expected in ("Vulnerability", "ReachabilityFinding", "RemediationItem",
                         "RunConfig", "RunStatus", "TraceEvent", "SourceRawResult"):
            assert expected in names

    def test_enums_are_included_too(self):
        """An enum is a type of its own in a checkpoint, not a string."""
        names = {name for _, name in contract_types()}
        assert {"ReachabilityStatus", "SBOMQuality", "ErrorCategory"} <= names

    def test_only_the_contract_modules_are_listed(self):
        assert {module for module, _ in contract_types()} <= set(CONTRACT_MODULES)

    def test_imported_classes_are_not_listed(self):
        """`schemas` imports BaseModel and Enum; they belong to their own modules."""
        assert not {name for module, name in contract_types()
                    if name in ("BaseModel", "Enum", "Path", "datetime")}

    def test_the_list_is_stable(self):
        assert contract_types() == contract_types()
        assert list(contract_types()) == sorted(contract_types())

    def test_it_covers_more_than_fifty_types(self):
        """A rough floor: the contracts alone declare dozens of models and enums."""
        assert len(contract_types()) > 50


# ======================================================== what it protects from
class TestWhyItMatters:
    OBJECT = AnalysisTarget(target_type="REPOSITORY", location="C:/projects/demo")

    def test_strict_without_the_allow_list_returns_a_plain_dict(self):
        """Measured, not assumed: no error, no usable object. A node would receive a
        dictionary where it expects a contract, and fail far from the cause."""
        serializer = JsonPlusSerializer(allowed_msgpack_modules=None)
        restored = serializer.loads_typed(serializer.dumps_typed(self.OBJECT))
        assert isinstance(restored, dict)
        assert not isinstance(restored, AnalysisTarget)

    def test_with_the_allow_list_the_object_comes_back(self):
        serializer = build_serializer()
        restored = serializer.loads_typed(serializer.dumps_typed(self.OBJECT))
        assert isinstance(restored, AnalysisTarget) and restored == self.OBJECT


# ============================================================== round trips
class TestRoundTrip:
    def round_trip(self, value):
        serializer = build_serializer()
        return serializer.loads_typed(serializer.dumps_typed(value))

    def test_a_vulnerability_keeps_its_type(self):
        from helpers import make_vuln
        restored = self.round_trip(make_vuln())
        assert isinstance(restored, Vulnerability) and restored == make_vuln()

    def test_a_finding_keeps_its_enums(self):
        from helpers import finding_kwargs
        finding = ReachabilityFinding(**finding_kwargs())
        restored = self.round_trip(finding)
        assert restored.status is finding.status and restored.level is finding.level

    def test_a_datetime_keeps_its_timezone(self):
        from fake_nodes import NOW
        result = SourceRawResult(source="OSV", status="OK", queried_at=NOW)
        restored = self.round_trip(result)
        assert restored.queried_at == NOW and restored.queried_at.tzinfo is not None

    def test_a_run_status_is_an_enum_again(self):
        assert self.round_trip(RunStatus.COMPLETED_PARTIAL) is RunStatus.COMPLETED_PARTIAL

    def test_a_dict_keyed_by_string_keeps_its_values_typed(self):
        from helpers import finding_kwargs
        value = {"CVE-1|pkg:pypi/a@1": ReachabilityFinding(**finding_kwargs())}
        restored = self.round_trip(value)
        assert isinstance(restored["CVE-1|pkg:pypi/a@1"], ReachabilityFinding)


# =========================================================== coverage of state
class TestCoverage:
    def final_state(self, **over):
        nodes = FakeNodes(**over)
        config = RunConfig(enabled_sources=["OSV", "NVD"], interactive=True)
        graph = build_scan_graph(nodes.mapping())
        state = new_state(SCAN, TARGET, config)
        return graph.invoke(state, runnable_config(SCAN, config))

    def test_nothing_in_a_real_final_state_is_missing(self):
        """The guarantee: everything a run can put in the state is covered."""
        assert missing_types(self.final_state(vulnerabilities=2, review_items=1).values()) == []

    def test_nothing_is_missing_in_a_degraded_run(self):
        assert missing_types(self.final_state(vulnerabilities=0,
                                              failing_sources=("NVD",)).values()) == []

    def test_an_uncovered_type_is_reported(self):
        """The detector itself is tested, so an empty result means something."""
        from agenticsbom.runtime.ports import Artifact, ExportKind
        artifact = Artifact(kind=ExportKind.SCAN_JSON, path="x", sha256="a" * 64,
                            size_bytes=1)
        reported = missing_types([artifact])
        assert ("agenticsbom.runtime.ports", "Artifact") in reported

    def test_non_project_types_are_not_reported(self):
        """Dates, paths and strings are handled natively by the serializer."""
        from datetime import datetime
        assert missing_types([datetime.now, "text", 42, None, {"a": [1, 2]}]) == []


# ================================================ the whole graph, checkpointed
class TestCheckpointedRun:
    def run_with(self, serde):
        nodes = FakeNodes(vulnerabilities=2)
        config = RunConfig(enabled_sources=["OSV"])
        saver = saver_with(serde)
        graph = build_scan_graph(nodes.mapping(), checkpointer=saver)
        graph.invoke(new_state(SCAN, TARGET, config), runnable_config(SCAN, config))
        return graph.get_state(runnable_config(SCAN, config)).values

    def test_the_state_read_back_is_still_typed(self):
        values = self.run_with(build_serializer())
        assert values["run_status"] is RunStatus.COMPLETED
        assert isinstance(next(iter(values["findings"].values())), ReachabilityFinding)
        assert isinstance(values["target"], AnalysisTarget)

    def test_the_state_read_back_is_complete(self):
        values = self.run_with(build_serializer())
        assert len(values["findings"]) == 2 and len(values["sections"]) == 8

    def test_nothing_is_missing_after_a_round_trip_through_sqlite(self):
        assert missing_types(self.run_with(build_serializer()).values()) == []

    def test_the_state_keys_survive(self):
        values = self.run_with(build_serializer())
        assert set(values) <= set(ScanState.__annotations__)


class TestNoWarning:
    """The test the design asked for: no `unregistered type` message in a full run.

    The library remembers which types it has already warned about, so the memory is
    cleared first; otherwise an earlier test would make this one pass for free.
    """

    def clear_memory(self):
        from langgraph.checkpoint.serde import jsonplus

        jsonplus._warned_unregistered_types.clear()

    def run(self, serde):
        nodes = FakeNodes(vulnerabilities=1)
        config = RunConfig(enabled_sources=["OSV"])
        graph = build_scan_graph(nodes.mapping(), checkpointer=saver_with(serde))
        graph.invoke(new_state(SCAN, TARGET, config), runnable_config(SCAN, config))
        graph.get_state(runnable_config(SCAN, config))

    def unregistered(self, caplog):
        return [r.getMessage() for r in caplog.records
                if "unregistered" in r.getMessage().lower()]

    def test_the_default_serializer_does_warn(self, caplog):
        """Shows the problem exists on this version, so the next test proves something."""
        self.clear_memory()
        with caplog.at_level(logging.WARNING):
            self.run(None)
        assert self.unregistered(caplog), "no warning: the test lever is broken"

    def test_our_serializer_warns_about_nothing(self, caplog):
        self.clear_memory()
        with caplog.at_level(logging.WARNING):
            self.run(build_serializer())
        assert self.unregistered(caplog) == []
