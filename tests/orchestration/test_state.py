"""Shared state and reducer tests (task E6-01).

The point of these tests is one sentence of the design: *writing a result twice must
not count it twice*. Everything else follows from it.
"""
from datetime import datetime, timezone
from typing import Annotated, get_args, get_origin, get_type_hints

import pytest

from agenticsbom.orchestration.state import (
    KEY_SEPARATOR, REDUCED_KEYS, ScanState, concat, item_key, merge_by_key, new_state,
    split_item_key, sum_counters,
)
from agenticsbom.runtime.contracts import (
    ErrorCategory, LlmMode, NodeError, RunConfig, RunStatus,
)
from agenticsbom.schemas import AnalysisTarget, ReachabilityFinding
from helpers import finding_kwargs

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
TARGET = AnalysisTarget(target_type="REPOSITORY", location="C:/projects/demo")
VULN = "CVE-2020-14343"
PURL = "pkg:pypi/pyyaml@5.3"


def error(node="a1_detect"):
    return NodeError(node=node, category=ErrorCategory.EXPECTED,
                     message="something happened", occurred_at=NOW)


def finding(status="UNKNOWN", **over):
    if status == "NOT_DEMONSTRATED":
        over.setdefault("analyzed_scope", ["src/"])  # the contract requires it
    return ReachabilityFinding(**finding_kwargs(status=status, **over))


# ======================================================================= keys
class TestItemKey:
    def test_round_trip(self):
        assert split_item_key(item_key(VULN, PURL)) == (VULN, PURL)

    def test_key_is_readable(self):
        assert item_key(VULN, PURL) == f"{VULN}{KEY_SEPARATOR}{PURL}"

    def test_a_purl_may_contain_the_separator(self):
        """The split takes the first separator, so only the id must be free of it."""
        odd = "pkg:pypi/weird@1.0?q=a|b"
        assert split_item_key(item_key(VULN, odd)) == (VULN, odd)

    def test_separator_in_the_id_rejected(self):
        with pytest.raises(ValueError, match="must not contain"):
            item_key("CVE|2020", PURL)

    @pytest.mark.parametrize("args", [("", PURL), (VULN, "")])
    def test_empty_part_rejected(self, args):
        with pytest.raises(ValueError, match="needs both"):
            item_key(*args)

    @pytest.mark.parametrize("bad", ["", "no-separator", "|only-purl", "only-id|"])
    def test_malformed_key_rejected(self, bad):
        with pytest.raises(ValueError, match="malformed item key"):
            split_item_key(bad)


# =================================================================== concat
class TestConcat:
    def test_both_empty(self):
        assert concat([], []) == []

    def test_none_is_treated_as_empty(self):
        assert concat(None, [1]) == [1] and concat([1], None) == [1]

    def test_order_is_kept(self):
        assert concat([1, 2], [3]) == [1, 2, 3]

    def test_repetition_is_kept(self):
        """A trace is a history: the same event twice really happened twice."""
        event = error()
        assert len(concat([event], [event])) == 2

    def test_inputs_are_not_modified(self):
        """A reducer that mutated its input would corrupt a checkpoint."""
        left = [1]
        concat(left, [2])
        assert left == [1]

    def test_result_is_a_new_list(self):
        left = [1]
        assert concat(left, []) is not left


# ============================================================== sum_counters
class TestSumCounters:
    def test_values_add_up(self):
        assert sum_counters({"api_calls": 2}, {"api_calls": 3}) == {"api_calls": 5}

    def test_new_counter_is_added(self):
        assert sum_counters({"a": 1}, {"b": 2}) == {"a": 1, "b": 2}

    def test_empty_sides(self):
        assert sum_counters(None, {"a": 1}) == {"a": 1}
        assert sum_counters({"a": 1}, None) == {"a": 1}

    def test_parallel_sources_accumulate(self):
        osv = {"api_calls": 1, "cache_hits": 0}
        nvd = {"api_calls": 14, "cache_hits": 9}
        assert sum_counters(osv, nvd) == {"api_calls": 15, "cache_hits": 9}

    def test_inputs_are_not_modified(self):
        left = {"a": 1}
        sum_counters(left, {"a": 1})
        assert left == {"a": 1}


# ============================================================== merge_by_key
class TestMergeByKey:
    def test_new_key_is_added(self):
        assert merge_by_key({"a": 1}, {"b": 2}) == {"a": 1, "b": 2}

    def test_same_key_is_replaced_not_duplicated(self):
        assert merge_by_key({"a": 1}, {"a": 2}) == {"a": 2}

    def test_empty_sides(self):
        assert merge_by_key(None, {"a": 1}) == {"a": 1}
        assert merge_by_key({"a": 1}, None) == {"a": 1}

    def test_inputs_are_not_modified(self):
        left = {"a": 1}
        merge_by_key(left, {"a": 2})
        assert left == {"a": 1}


# ====================================================== the rule that matters
class TestWritingTwice:
    def test_a_finding_written_twice_is_stored_once(self):
        """After a resume, a node restarts from the beginning of its function and
        writes its result again. The count must not move."""
        key = item_key(VULN, PURL)
        first = merge_by_key({}, {key: finding()})
        second = merge_by_key(first, {key: finding()})
        assert len(second) == 1

    def test_the_second_write_wins(self):
        key = item_key(VULN, PURL)
        state = merge_by_key({key: finding("UNKNOWN")}, {key: finding("NOT_DEMONSTRATED")})
        assert state[key].status.value == "NOT_DEMONSTRATED"

    def test_a_list_would_have_counted_it_twice(self):
        """The contrast that justifies the choice of reducer."""
        assert len(concat([finding()], [finding()])) == 2

    def test_two_different_vulnerabilities_coexist(self):
        other = item_key("CVE-2021-0001", PURL)
        state = merge_by_key({item_key(VULN, PURL): finding()}, {other: finding()})
        assert len(state) == 2

    def test_the_same_vulnerability_on_two_packages_coexists(self):
        a = item_key(VULN, "pkg:pypi/pyyaml@5.3")
        b = item_key(VULN, "pkg:pypi/other@1.0")
        assert len(merge_by_key({a: finding()}, {b: finding()})) == 2


# ===================================================== the state declaration
class TestScanState:
    HINTS = get_type_hints(ScanState, include_extras=True)

    EXPECTED_KEYS = {
        "scan_id", "target", "run_config", "use_syft",
        "run_status", "errors", "events", "counters",
        "inventory", "a1_choices", "a1_choice_id", "sbom",
        "syft_result", "analysis_packages",
        "source_results", "availability", "vuln_result", "a2_issues",
        "findings", "remediation_items",
        "review_queue", "human_decisions",
        "fact_sheet", "sections",
        "a5_validation_errors", "a5_validation_warnings",
        "report_paths",
    }

    def declared_reducers(self):
        found = {}
        for name, hint in self.HINTS.items():
            if get_origin(hint) is Annotated:
                found[name] = get_args(hint)[1]
        return found

    def test_the_state_holds_exactly_the_keys_of_the_design(self):
        assert set(self.HINTS) == self.EXPECTED_KEYS

    def test_reduced_keys_match_the_declaration(self):
        """Guard against drift between the table and the annotations."""
        assert self.declared_reducers() == REDUCED_KEYS

    def test_every_fan_out_key_has_a_reducer(self):
        for name in ("errors", "events", "counters", "source_results", "availability",
                     "findings", "remediation_items"):
            assert name in self.declared_reducers(), f"{name} is written in parallel"

    def test_single_writer_keys_have_no_reducer(self):
        """Overwriting is LangGraph's default; declaring a reducer would hide a bug."""
        for name in ("scan_id", "target", "run_config", "run_status", "sbom",
                     "vuln_result", "fact_sheet"):
            assert name not in self.declared_reducers()

    def test_no_secret_and_no_client_in_the_state(self):
        """Keys, HTTP clients, rate limiters and database connections stay outside."""
        forbidden = ("key", "token", "secret", "password", "client", "session",
                     "connection", "limiter")
        assert [k for k in self.HINTS if any(word in k for word in forbidden)] == []

    def test_no_raw_advisory_text_in_the_state(self):
        """Raw payloads stay in the cache and are re-read on demand."""
        assert not {"raw", "payload", "advisory_texts", "file_contents"} & set(self.HINTS)


# ================================================================ new_state
class TestNewState:
    def state(self):
        return new_state("s-0042", TARGET, RunConfig())

    def test_a_run_starts_queued(self):
        assert self.state()["run_status"] is RunStatus.QUEUED

    def test_input_is_carried(self):
        state = self.state()
        assert state["scan_id"] == "s-0042" and state["target"] == TARGET
        assert state["run_config"].llm_mode is LlmMode.OFF

    @pytest.mark.parametrize("key", sorted(REDUCED_KEYS))
    def test_every_reduced_key_starts_empty(self, key):
        """Nodes can read them without checking for None."""
        value = self.state()[key]
        assert value == [] or value == {}

    def test_results_are_absent_until_produced(self):
        """An absent key is honest: 'not computed yet' is not 'empty result'."""
        state = self.state()
        for key in ("sbom", "vuln_result", "fact_sheet", "inventory"):
            assert key not in state

    def test_two_runs_do_not_share_their_containers(self):
        first, second = self.state(), self.state()
        first["findings"][item_key(VULN, PURL)] = finding()
        assert second["findings"] == {}
