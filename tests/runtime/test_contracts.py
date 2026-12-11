"""Runtime contract tests (task E0-01).

Each test checks one explicit rule; `match=` proves the object is rejected for the
intended reason and not by accident.
"""
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from agenticsbom.runtime.contracts import (
    TERMINAL_STATUSES, DecidedBy, DecisionType, ErrorCategory, HumanDecision, InventoryFile,
    InventoryFileStatus, LlmMode, NodeError, RepoInventory, ReviewItem, ReviewKind, RunConfig,
    RunStatus, Severity, SourceRawResult, TraceEvent, check_decision_against_item, is_terminal,
)
from agenticsbom.schemas import AdvisorySource, AnalysisTarget, Ecosystem, ScannerTool

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
TARGET = AnalysisTarget(target_type="REPOSITORY", location="C:/projects/demo")
PURL = "pkg:pypi/pyyaml@5.3"
VULN = "CVE-2020-14343"


# =================================================================== RunStatus
class TestRunStatus:
    def test_the_eight_states_exist(self):
        assert {s.value for s in RunStatus} == {
            "QUEUED", "RUNNING", "WAITING_HUMAN", "COMPLETED", "COMPLETED_PARTIAL",
            "STOPPED_INSUFFICIENT_DATA", "FAILED", "CANCELLED",
        }

    def test_stale_is_not_a_stored_status(self):
        """STALE is derived from the heartbeat at display time, never persisted."""
        assert "STALE" not in {s.value for s in RunStatus}

    @pytest.mark.parametrize("status", [
        RunStatus.COMPLETED, RunStatus.COMPLETED_PARTIAL, RunStatus.STOPPED_INSUFFICIENT_DATA,
        RunStatus.FAILED, RunStatus.CANCELLED,
    ])
    def test_terminal_statuses(self, status):
        assert is_terminal(status) and status in TERMINAL_STATUSES

    @pytest.mark.parametrize("status", [
        RunStatus.QUEUED, RunStatus.RUNNING, RunStatus.WAITING_HUMAN,
    ])
    def test_non_terminal_statuses(self, status):
        assert not is_terminal(status)


# =================================================================== RunConfig
class TestRunConfig:
    def test_defaults_are_the_deterministic_mode(self):
        cfg = RunConfig()
        assert cfg.llm_mode is LlmMode.OFF
        assert cfg.interactive is False
        assert cfg.enable_function_level is False
        assert cfg.stop_after is None
        assert cfg.uses_llm is False

    def test_cloud_mode_uses_llm(self):
        assert RunConfig(llm_mode="cloud").uses_llm is True

    def test_advisory_and_scanner_sources_are_accepted(self):
        cfg = RunConfig(enabled_sources=["OSV", "GHSA", "GRYPE"])
        assert cfg.enabled_sources == [AdvisorySource.OSV, AdvisorySource.GHSA, ScannerTool.GRYPE]

    def test_enrichment_is_not_a_queryable_source(self):
        """EPSS and KEV never create or confirm a vulnerability: they are not sources."""
        with pytest.raises(ValidationError):
            RunConfig(enabled_sources=["EPSS"])

    def test_duplicate_source_rejected(self):
        with pytest.raises(ValidationError, match="duplicate entry in enabled_sources"):
            RunConfig(enabled_sources=["OSV", "OSV"])

    def test_empty_source_list_is_allowed(self):
        """The router handles the empty fan-out explicitly, so no source is a valid run."""
        assert RunConfig(enabled_sources=[]).enabled_sources == []

    def test_llm_budget_without_llm_rejected(self):
        with pytest.raises(ValidationError, match="llm_budget is meaningless"):
            RunConfig(llm_mode="off", llm_budget=100)

    def test_llm_budget_allowed_in_cloud_mode(self):
        assert RunConfig(llm_mode="cloud", llm_budget=100).llm_budget == 100

    @pytest.mark.parametrize("value", [0, 33])
    def test_max_concurrency_bounds(self, value):
        with pytest.raises(ValidationError):
            RunConfig(max_concurrency=value)

    def test_stop_after_accepts_the_four_agents(self):
        for stage in ("a1", "a2", "a3", "a4"):
            assert RunConfig(stop_after=stage).stop_after == stage

    def test_stop_after_a5_rejected(self):
        """a5 is the last stage: stopping after it is the same as a full run."""
        with pytest.raises(ValidationError):
            RunConfig(stop_after="a5")

    def test_unknown_field_rejected(self):
        with pytest.raises(ValidationError):
            RunConfig(llm_api_key="secret")


# =================================================================== NodeError
class TestNodeError:
    def kwargs(self, **over):
        base = dict(node="a2_query_source", category=ErrorCategory.TRANSIENT,
                    message="timeout after 3 retries", occurred_at=NOW)
        base.update(over)
        return base

    def test_valid(self):
        err = NodeError(**self.kwargs())
        assert err.severity is Severity.ERROR  # default

    def test_five_categories_of_the_design(self):
        assert {c.value for c in ErrorCategory} == {
            "EXPECTED", "TRANSIENT", "UNEXPECTED_IN_PARALLEL_TASK",
            "UNEXPECTED_IN_NODE", "LLM_UNAVAILABLE",
        }

    def test_empty_message_rejected(self):
        with pytest.raises(ValidationError):
            NodeError(**self.kwargs(message=""))

    def test_fan_out_context_is_optional(self):
        err = NodeError(**self.kwargs(category=ErrorCategory.UNEXPECTED_IN_PARALLEL_TASK,
                                      vuln_id=VULN, purl=PURL))
        assert err.vuln_id == VULN and err.purl == PURL

    def test_unknown_field_rejected(self):
        with pytest.raises(ValidationError):
            NodeError(**self.kwargs(traceback="File ...\n  secret_key=abc"))


# ================================================================== TraceEvent
class TestTraceEvent:
    def kwargs(self, **over):
        base = dict(scan_id="s-0042", node="a1_detect", at=NOW,
                    decided_by=DecidedBy.CODE, outcome="ok")
        base.update(over)
        return base

    def test_valid(self):
        ev = TraceEvent(**self.kwargs())
        assert ev.severity is Severity.INFO and ev.counters == {}

    def test_counters_hold_integers_only(self):
        ev = TraceEvent(**self.kwargs(counters={"api_calls": 1, "cache_hits": 0}))
        assert ev.counters["api_calls"] == 1

    def test_a_secret_cannot_be_stored_in_a_counter(self):
        """Security by construction: counters are integers, so no key can travel here."""
        with pytest.raises(ValidationError):
            TraceEvent(**self.kwargs(counters={"api_key": "sk-123456"}))

    def test_negative_counter_rejected(self):
        with pytest.raises(ValidationError, match="cannot be negative"):
            TraceEvent(**self.kwargs(counters={"api_calls": -1}))

    def test_llm_decision_must_name_its_model(self):
        with pytest.raises(ValidationError, match="must name the model"):
            TraceEvent(**self.kwargs(decided_by=DecidedBy.LLM))

    def test_llm_decision_with_model_accepted(self):
        ev = TraceEvent(**self.kwargs(decided_by=DecidedBy.LLM, model="local/qwen2.5",
                                      prompt_version="a1@v2"))
        assert ev.model == "local/qwen2.5"

    def test_code_decision_cannot_claim_a_model(self):
        with pytest.raises(ValidationError, match="only meaningful when decided_by is LLM"):
            TraceEvent(**self.kwargs(decided_by=DecidedBy.CODE, model="gpt-x"))

    def test_human_decision_is_traceable(self):
        assert TraceEvent(**self.kwargs(node="human_review",
                                        decided_by=DecidedBy.HUMAN)).decided_by is DecidedBy.HUMAN

    def test_enrichment_source_is_allowed_on_an_event(self):
        assert TraceEvent(**self.kwargs(node="a2_enrich", source="KEV")).source is not None

    def test_free_form_payload_rejected(self):
        with pytest.raises(ValidationError):
            TraceEvent(**self.kwargs(payload={"authorization": "Bearer abc"}))


# =============================================================== RepoInventory
class TestRepoInventory:
    def test_valid(self):
        inv = RepoInventory(
            target=TARGET,
            files=[InventoryFile(path="uv.lock", status="PARSED", ecosystem="pypi"),
                   InventoryFile(path="pyproject.toml", status="DETECTED", ecosystem="pypi")],
            n_files_scanned=120,
        )
        assert inv.ecosystems == [Ecosystem.PYPI]

    def test_empty_inventory_is_valid(self):
        """A target with no dependency file is a real case: it leads to INSUFFICIENT_DATA."""
        assert RepoInventory(target=TARGET).files == []

    def test_duplicate_path_rejected(self):
        with pytest.raises(ValidationError, match="duplicate path"):
            RepoInventory(target=TARGET, n_files_scanned=2, files=[
                InventoryFile(path="uv.lock", status="PARSED"),
                InventoryFile(path="uv.lock", status="PARSED"),
            ])

    def test_scanned_count_cannot_be_smaller_than_listed_files(self):
        with pytest.raises(ValidationError, match="n_files_scanned cannot be smaller"):
            RepoInventory(target=TARGET, n_files_scanned=0,
                          files=[InventoryFile(path="uv.lock", status="PARSED")])

    def test_unreadable_file_must_say_why(self):
        with pytest.raises(ValidationError, match="UNREADABLE requires a detail"):
            InventoryFile(path="poetry.lock", status="UNREADABLE")

    def test_unsupported_file_must_say_why(self):
        with pytest.raises(ValidationError, match="UNSUPPORTED requires a detail"):
            InventoryFile(path="yarn.lock", status="UNSUPPORTED")

    def test_file_content_cannot_be_stored(self):
        """A1 reasons on names and parse statuses, never on file contents."""
        with pytest.raises(ValidationError):
            InventoryFile(path="uv.lock", status="PARSED", content="[[package]] ...")

    def test_ecosystem_stays_unknown_when_not_identified(self):
        assert InventoryFile(path="deps.txt", status="DETECTED").ecosystem is None


# ============================================================ SourceRawResult
class TestSourceRawResult:
    def kwargs(self, **over):
        base = dict(source="OSV", status="OK", queried_at=NOW, n_records=2,
                    advisory_ids=["GHSA-8q59-q68h-6hv4", "PYSEC-2021-142"],
                    cache_refs=["osv/GHSA-8q59-q68h-6hv4.json"], api_calls=3)
        base.update(over)
        return base

    def test_valid(self):
        res = SourceRawResult(**self.kwargs())
        assert res.n_records == 2 and res.retries == 0

    def test_raw_payload_cannot_travel_in_the_state(self):
        """Advisory texts stay in the disk cache and are re-read on demand."""
        with pytest.raises(ValidationError):
            SourceRawResult(**self.kwargs(payload={"details": "long advisory text"}))

    def test_duplicate_advisory_id_rejected(self):
        with pytest.raises(ValidationError, match="duplicate advisory id"):
            SourceRawResult(**self.kwargs(advisory_ids=["GHSA-aaaa-bbbb-cccc"] * 2))

    def test_n_records_cannot_be_smaller_than_ids(self):
        with pytest.raises(ValidationError, match="n_records cannot be smaller"):
            SourceRawResult(**self.kwargs(n_records=1))

    def test_ok_source_carries_no_error(self):
        with pytest.raises(ValidationError, match="OK source carries no error"):
            SourceRawResult(**self.kwargs(error="boom"))

    def test_rate_limited_requires_an_error(self):
        with pytest.raises(ValidationError, match="RATE_LIMITED requires an error"):
            SourceRawResult(**self.kwargs(status="RATE_LIMITED"))

    def test_unavailable_returns_no_record(self):
        with pytest.raises(ValidationError, match="UNAVAILABLE source returns no record"):
            SourceRawResult(**self.kwargs(status="UNAVAILABLE", error="connection refused"))

    def test_unavailable_valid_when_empty(self):
        res = SourceRawResult(source="NVD", status="UNAVAILABLE", queried_at=NOW,
                              n_records=0, advisory_ids=[], error="connection refused")
        assert res.n_records == 0

    def test_skipped_source_made_no_call(self):
        with pytest.raises(ValidationError, match="SKIPPED source makes no call"):
            SourceRawResult(source="GHSA", status="SKIPPED", queried_at=NOW, api_calls=1)

    def test_partial_source_keeps_its_records(self):
        res = SourceRawResult(**self.kwargs(status="PARTIAL", error="page 2 timed out"))
        assert res.n_records == 2

    def test_enrichment_source_is_accepted(self):
        res = SourceRawResult(source="EPSS", status="OK", queried_at=NOW, n_records=5)
        assert res.advisory_ids == []


# ================================================================= ReviewItem
class TestReviewItem:
    def remediation(self, **over):
        base = dict(item_id="r-1", kind=ReviewKind.REMEDIATION, vuln_id=VULN, purl=PURL,
                    reason="major version change requires human validation",
                    allowed_decisions=[DecisionType.ACKNOWLEDGED, DecisionType.APPROVED,
                                       DecisionType.REJECTED])
        base.update(over)
        return ReviewItem(**base)

    def reachability(self, **over):
        base = dict(item_id="x-1", kind=ReviewKind.REACHABILITY, vuln_id=VULN, purl=PURL,
                    reason="unknown at function level after three attempts",
                    allowed_decisions=[DecisionType.ACKNOWLEDGED])
        base.update(over)
        return ReviewItem(**base)

    def test_remediation_item_offers_the_three_decisions(self):
        assert len(self.remediation().allowed_decisions) == 3

    def test_reachability_item_can_only_be_acknowledged(self):
        assert self.reachability().allowed_decisions == [DecisionType.ACKNOWLEDGED]

    def test_a_human_cannot_approve_a_reachability_status(self):
        """No human statement produces code evidence, so it never sets reachability."""
        with pytest.raises(ValidationError, match="can only be ACKNOWLEDGED"):
            self.reachability(allowed_decisions=[DecisionType.ACKNOWLEDGED,
                                                 DecisionType.APPROVED])

    def test_empty_allowed_decisions_rejected(self):
        with pytest.raises(ValidationError):
            self.remediation(allowed_decisions=[])

    def test_duplicate_decision_rejected(self):
        with pytest.raises(ValidationError, match="duplicate entry in allowed_decisions"):
            self.remediation(allowed_decisions=[DecisionType.APPROVED, DecisionType.APPROVED])

    def test_short_reason_rejected(self):
        with pytest.raises(ValidationError):
            self.remediation(reason="why")

    def test_item_cannot_carry_a_status(self):
        with pytest.raises(ValidationError):
            self.remediation(reachability_status="REACHABLE")


# ============================================================== HumanDecision
class TestHumanDecision:
    def test_valid(self):
        d = HumanDecision(item_id="r-1", decision=DecisionType.APPROVED, decided_at=NOW)
        assert d.note is None

    def test_rejection_requires_a_note(self):
        with pytest.raises(ValidationError, match="REJECTED requires a note"):
            HumanDecision(item_id="r-1", decision=DecisionType.REJECTED, decided_at=NOW)

    def test_blank_note_is_not_a_note(self):
        with pytest.raises(ValidationError, match="REJECTED requires a note"):
            HumanDecision(item_id="r-1", decision=DecisionType.REJECTED, decided_at=NOW,
                          note="   ")

    def test_rejection_with_note_accepted(self):
        d = HumanDecision(item_id="r-1", decision=DecisionType.REJECTED, decided_at=NOW,
                          note="the major upgrade breaks our API")
        assert d.decision is DecisionType.REJECTED

    def test_decision_cannot_set_a_reachability_status(self):
        with pytest.raises(ValidationError):
            HumanDecision(item_id="x-1", decision=DecisionType.ACKNOWLEDGED, decided_at=NOW,
                          status="NOT_AFFECTED")


# ========================================================= cross-check helper
class TestCheckDecisionAgainstItem:
    item = ReviewItem(item_id="x-1", kind=ReviewKind.REACHABILITY, vuln_id=VULN, purl=PURL,
                      reason="unknown at function level after three attempts",
                      allowed_decisions=[DecisionType.ACKNOWLEDGED])

    def test_matching_decision_has_no_problem(self):
        d = HumanDecision(item_id="x-1", decision=DecisionType.ACKNOWLEDGED, decided_at=NOW)
        assert check_decision_against_item(d, self.item) == []

    def test_wrong_item_is_reported(self):
        d = HumanDecision(item_id="r-9", decision=DecisionType.ACKNOWLEDGED, decided_at=NOW)
        assert "decision targets" in check_decision_against_item(d, self.item)[0]

    def test_forbidden_decision_is_reported(self):
        d = HumanDecision(item_id="x-1", decision=DecisionType.APPROVED, decided_at=NOW)
        problems = check_decision_against_item(d, self.item)
        assert any("not allowed for this item" in p for p in problems)
