"""AgenticSBOM runtime contracts (Pydantic v2).

`schemas.py` holds what the five agents *produce* (SBOM, vulnerabilities, findings,
remediation, report facts). This module holds what the *execution* needs: how a run is
configured, which state it is in, what happened during it, and what a human was asked
to review.

Design rules enforced here (see docs/step7_langgraph_workflow.md and step8):
- extra="forbid" everywhere, like `schemas.py`: an unexpected field is an error.
- A trace carries no secret by construction: `TraceEvent` has integer counters only,
  never a free-form payload. Text fields are short and are masked upstream by
  `security/secrets.py` (task E0-04).
- Raw advisory text never travels in the graph state: `SourceRawResult` records what a
  source returned and where the payload is cached, never the payload itself.
- A human decision never produces a reachability status: `HumanDecision` carries a
  review status and nothing else, and a reachability review can only be acknowledged.
- Unknown stays unknown: optional fields default to None, never to a guess.
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agenticsbom.schemas import AnalysisTarget, AnySource, Ecosystem, QuerySource, SourceStatus


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------- enums
class RunStatus(str, Enum):
    """Lifecycle of one scan. QUEUED and CANCELLED were added by step 8.

    STALE is deliberately absent: it is derived at display time from the worker
    heartbeat and is never stored (docs/step8_dashboard_design.md section 4).
    """
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    WAITING_HUMAN = "WAITING_HUMAN"
    COMPLETED = "COMPLETED"
    COMPLETED_PARTIAL = "COMPLETED_PARTIAL"
    STOPPED_INSUFFICIENT_DATA = "STOPPED_INSUFFICIENT_DATA"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


TERMINAL_STATUSES = frozenset({
    RunStatus.COMPLETED,
    RunStatus.COMPLETED_PARTIAL,
    RunStatus.STOPPED_INSUFFICIENT_DATA,
    RunStatus.FAILED,
    RunStatus.CANCELLED,
})


def is_terminal(status: RunStatus) -> bool:
    """True when no further node will run for this scan."""
    return status in TERMINAL_STATUSES


class LlmMode(str, Enum):
    """OFF is the normal path: every node has a deterministic fallback."""
    OFF = "off"
    CLOUD = "cloud"
    LOCAL = "local"


StopAfter = Literal["a1", "a2", "a3", "a4"]


class Severity(str, Enum):
    """Severity of a trace event or of a node error. Not a vulnerability severity."""
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"


class DecidedBy(str, Enum):
    """Who produced the result of a node. The business contracts do not carry this,
    so the audit trail is the only place where it is recorded (step 8 section 7.3)."""
    CODE = "CODE"
    LLM = "LLM"
    HUMAN = "HUMAN"


class ErrorCategory(str, Enum):
    """The five categories of docs/step7_langgraph_workflow.md section 10."""
    EXPECTED = "EXPECTED"                                  # typed value, flow continues
    TRANSIENT = "TRANSIENT"                                # retried in tools/, then a source status
    UNEXPECTED_IN_PARALLEL_TASK = "UNEXPECTED_IN_PARALLEL_TASK"  # isolated by the wrapper
    UNEXPECTED_IN_NODE = "UNEXPECTED_IN_NODE"              # propagated, resumable from checkpoint
    LLM_UNAVAILABLE = "LLM_UNAVAILABLE"                    # quota or provider down, fallback used


class InventoryFileStatus(str, Enum):
    DETECTED = "DETECTED"        # recognised dependency file, not parsed yet
    PARSED = "PARSED"
    UNREADABLE = "UNREADABLE"    # permission, encoding, size limit
    UNSUPPORTED = "UNSUPPORTED"  # recognised format we cannot parse yet


class ReviewKind(str, Enum):
    REACHABILITY = "REACHABILITY"
    REMEDIATION = "REMEDIATION"


class DecisionType(str, Enum):
    """The three answers offered to a human (step 7 section 8)."""
    ACKNOWLEDGED = "ACKNOWLEDGED"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


# ------------------------------------------------------------------- run
class RunConfig(Strict):
    """How one scan is executed. Holds no secret and no client: API keys stay in
    `config.Settings` and never enter the graph state."""
    llm_mode: LlmMode = LlmMode.OFF
    interactive: bool = False              # False is mandatory for tests and evaluation
    enable_function_level: bool = False
    enabled_sources: list[QuerySource] = Field(default_factory=list)
    max_concurrency: int = Field(default=4, ge=1, le=32)  # default to calibrate on measures
    llm_budget: Optional[int] = Field(default=None, ge=0)  # max LLM calls for the run
    stop_after: Optional[StopAfter] = None

    @model_validator(mode="after")
    def _rules(self):
        if len(self.enabled_sources) != len(set(self.enabled_sources)):
            raise ValueError("duplicate entry in enabled_sources")
        if self.llm_mode == LlmMode.OFF and self.llm_budget is not None:
            raise ValueError("llm_budget is meaningless when llm_mode is off")
        return self

    @property
    def uses_llm(self) -> bool:
        return self.llm_mode != LlmMode.OFF


class NodeError(Strict):
    """One failure recorded during the run. The message is already cleaned: no secret,
    no key path, no raw repository content."""
    node: str = Field(min_length=1, max_length=80)
    category: ErrorCategory
    severity: Severity = Severity.ERROR
    message: str = Field(min_length=1, max_length=500)
    occurred_at: datetime
    exception_type: Optional[str] = Field(default=None, max_length=120)
    vuln_id: Optional[str] = None   # set when the failure happened inside a fan-out task
    purl: Optional[str] = None
    source: Optional[AnySource] = None


class TraceEvent(Strict):
    """One line of the audit trail: which node, what outcome, decided by code or LLM.

    Security by construction: the only structured payload is `counters`, a mapping of
    names to integers. A secret cannot be stored in an integer, so no API key, header
    or token value can travel in an event.
    """
    scan_id: str = Field(min_length=1, max_length=64)
    node: str = Field(min_length=1, max_length=80)
    at: datetime
    decided_by: DecidedBy
    outcome: str = Field(min_length=1, max_length=60)   # "ok", "RATE_LIMITED", "fallback"
    severity: Severity = Severity.INFO
    source: Optional[AnySource] = None
    counters: dict[str, int] = Field(default_factory=dict)  # api_calls, cache_hits, tokens_in...
    model: Optional[str] = Field(default=None, max_length=120)
    prompt_version: Optional[str] = Field(default=None, max_length=40)
    detail: Optional[str] = Field(default=None, max_length=300)

    @model_validator(mode="after")
    def _rules(self):
        for key, value in self.counters.items():
            if value < 0:
                raise ValueError(f"counter {key!r} cannot be negative")
        if self.decided_by == DecidedBy.LLM and not self.model:
            raise ValueError("an LLM decision must name the model that produced it")
        if self.decided_by != DecidedBy.LLM and self.model is not None:
            raise ValueError("model is only meaningful when decided_by is LLM")
        return self


# ------------------------------------------------------------------ agent 1
class InventoryFile(Strict):
    """A dependency file seen in the target. Never its content: A1 reasons on names
    and parse statuses only (see prompts/a1_sbom_strategy.md)."""
    path: str = Field(min_length=1, max_length=512)
    status: InventoryFileStatus
    ecosystem: Optional[Ecosystem] = None
    size_bytes: Optional[int] = Field(default=None, ge=0)
    detail: Optional[str] = Field(default=None, max_length=200)

    @model_validator(mode="after")
    def _rules(self):
        if self.status in (InventoryFileStatus.UNREADABLE, InventoryFileStatus.UNSUPPORTED) \
                and not self.detail:
            raise ValueError(f"{self.status.value} requires a detail explaining why")
        return self


class RepoInventory(Strict):
    """What `a1_detect` found. Input of the A1 choice, and evidence for the report."""
    target: AnalysisTarget
    files: list[InventoryFile] = Field(default_factory=list)
    n_files_scanned: int = Field(default=0, ge=0)
    limitations: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _rules(self):
        paths = [f.path for f in self.files]
        if len(paths) != len(set(paths)):
            raise ValueError("duplicate path in files")
        if self.n_files_scanned < len(self.files):
            raise ValueError("n_files_scanned cannot be smaller than the files listed")
        return self

    @property
    def ecosystems(self) -> list[Ecosystem]:
        seen: list[Ecosystem] = []
        for f in self.files:
            if f.ecosystem is not None and f.ecosystem not in seen:
                seen.append(f.ecosystem)
        return seen


# ------------------------------------------------------------------ agent 2
class SourceRawResult(Strict):
    """What one source answered, before normalisation.

    The payload itself is NOT here: raw advisory texts stay in the disk cache and are
    re-read on demand (step 7 section 2). Only identifiers and counters travel.
    """
    source: AnySource
    status: SourceStatus
    queried_at: datetime
    n_records: int = Field(default=0, ge=0)
    advisory_ids: list[str] = Field(default_factory=list)
    cache_refs: list[str] = Field(default_factory=list)  # keys to re-read the payload
    api_calls: int = Field(default=0, ge=0)
    cache_hits: int = Field(default=0, ge=0)
    retries: int = Field(default=0, ge=0)
    error: Optional[str] = Field(default=None, max_length=300)

    @model_validator(mode="after")
    def _rules(self):
        if len(self.advisory_ids) != len(set(self.advisory_ids)):
            raise ValueError("duplicate advisory id")
        if self.n_records < len(self.advisory_ids):
            raise ValueError("n_records cannot be smaller than the advisory ids listed")
        if self.status == SourceStatus.OK and self.error is not None:
            raise ValueError("an OK source carries no error")
        if self.status in (SourceStatus.UNAVAILABLE, SourceStatus.RATE_LIMITED) and not self.error:
            raise ValueError(f"{self.status.value} requires an error message")
        if self.status == SourceStatus.UNAVAILABLE and self.n_records:
            raise ValueError("an UNAVAILABLE source returns no record")
        if self.status == SourceStatus.SKIPPED and (self.api_calls or self.n_records):
            raise ValueError("a SKIPPED source makes no call and returns no record")
        return self


# ------------------------------------------------------------- human review
class ReviewItem(Strict):
    """One element put in front of a human before A5.

    A reachability item can only be acknowledged: no human statement produces code
    evidence, so it must never change a reachability status (step 7 section 8).
    """
    item_id: str = Field(min_length=1, max_length=64)
    kind: ReviewKind
    vuln_id: str = Field(min_length=1)
    purl: str = Field(min_length=1)
    reason: str = Field(min_length=10, max_length=300)
    summary: str = Field(default="", max_length=300)
    allowed_decisions: list[DecisionType] = Field(min_length=1)

    @model_validator(mode="after")
    def _rules(self):
        if len(self.allowed_decisions) != len(set(self.allowed_decisions)):
            raise ValueError("duplicate entry in allowed_decisions")
        if self.kind == ReviewKind.REACHABILITY and \
                self.allowed_decisions != [DecisionType.ACKNOWLEDGED]:
            raise ValueError(
                "a reachability review can only be ACKNOWLEDGED: "
                "a human decision never produces a reachability status"
            )
        return self


class HumanDecision(Strict):
    """A human answer to one ReviewItem. It sets a review status and nothing else:
    there is deliberately no field able to carry a reachability or a risk status."""
    item_id: str = Field(min_length=1, max_length=64)
    decision: DecisionType
    decided_at: datetime
    note: Optional[str] = Field(default=None, max_length=1000)

    @model_validator(mode="after")
    def _rules(self):
        if self.decision == DecisionType.REJECTED and not (self.note or "").strip():
            raise ValueError("REJECTED requires a note explaining the rejection")
        return self


def check_decision_against_item(decision: HumanDecision, item: ReviewItem) -> list[str]:
    """Cross-check a human answer against the item it answers, the same way the
    check_* functions of schemas.py cross-check an LLM output against its input."""
    problems: list[str] = []
    if decision.item_id != item.item_id:
        problems.append(f"decision targets {decision.item_id!r}, item is {item.item_id!r}")
    if decision.decision not in item.allowed_decisions:
        allowed = ", ".join(d.value for d in item.allowed_decisions)
        problems.append(f"{decision.decision.value} is not allowed for this item (allowed: {allowed})")
    return problems


__all__ = [
    "Strict",
    "RunStatus", "TERMINAL_STATUSES", "is_terminal",
    "LlmMode", "StopAfter", "Severity", "DecidedBy", "ErrorCategory",
    "InventoryFileStatus", "ReviewKind", "DecisionType",
    "RunConfig", "NodeError", "TraceEvent",
    "InventoryFile", "RepoInventory",
    "SourceRawResult",
    "ReviewItem", "HumanDecision", "check_decision_against_item",
]
