"""Test doubles for the seven ports (task E0-02).

They are deliberately simple and deterministic: no clock, no network, no file, no LLM.
Every fake records what it was asked to do, so a test can assert on the calls instead
of on side effects. `fake_toolbox()` wires them all together the way
`worker/wiring.py` will later wire the real implementations.
"""
from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from agenticsbom.runtime.contracts import (
    LlmMode,
    NodeError,
    RunStatus,
    SourceRawResult,
    TraceEvent,
)
from agenticsbom.runtime.ports import (
    Artifact,
    ExportKind,
    LlmAnswer,
    ToolResult,
    Toolbox,
)
from agenticsbom.schemas import EPSSData, KEVData, SourceAvailability

START = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)


class FakeClock:
    """Advances by a fixed step at every call, so ordering is reproducible."""

    def __init__(self, start: datetime = START, step_seconds: float = 1.0):
        self._current = start
        self._step = timedelta(seconds=step_seconds)
        self.calls = 0

    def now(self) -> datetime:
        value = self._current
        self._current = self._current + self._step
        self.calls += 1
        return value


class FakeSourceClient:
    """One advisory source. `raw` holds the payloads that `read_raw` serves, keyed by
    cache reference, the way the real disk cache will."""

    def __init__(
        self,
        source: str = "OSV",
        result: Optional[SourceRawResult] = None,
        raw: Optional[Mapping[str, Mapping[str, Any]]] = None,
        availability: Optional[SourceAvailability] = None,
    ):
        self.source = source
        self._result = result or SourceRawResult(
            source=source, status="OK", queried_at=START, n_records=0
        )
        self._raw = dict(raw or {})
        self._availability = availability or SourceAvailability(source=source, status="OK")
        self.queries: list[list[str]] = []
        self.reads: list[str] = []

    def query(self, purls: Sequence[str]) -> SourceRawResult:
        self.queries.append(list(purls))
        return self._result

    def read_raw(self, cache_ref: str) -> Mapping[str, Any]:
        self.reads.append(cache_ref)
        if cache_ref not in self._raw:
            raise KeyError(f"nothing cached under {cache_ref!r}")
        return self._raw[cache_ref]

    def availability(self) -> SourceAvailability:
        return self._availability


class FakeEnrichmentClient:
    def __init__(
        self,
        source: str = "EPSS",
        data: Optional[Mapping[str, EPSSData | KEVData]] = None,
        result: Optional[SourceRawResult] = None,
    ):
        self.source = source
        self._data = dict(data or {})
        self._result = result or SourceRawResult(
            source=source, status="OK", queried_at=START, n_records=len(self._data)
        )
        self.calls: list[list[str]] = []

    def fetch(
        self, cve_ids: Sequence[str]
    ) -> tuple[SourceRawResult, Mapping[str, EPSSData | KEVData]]:
        self.calls.append(list(cve_ids))
        return self._result, {k: v for k, v in self._data.items() if k in set(cve_ids)}


class OffLlmClient:
    """The llm_mode=off implementation: never answers, always says why. Wiring this one
    is what makes the deterministic mode a real mode and not an untested branch."""

    mode = LlmMode.OFF

    def __init__(self, reason: str = "llm_mode=off"):
        self.reason = reason
        self.calls: list[str] = []

    def complete_json(
        self, prompt_id: str, payload: Mapping[str, Any], *, attempt: int = 1
    ) -> LlmAnswer:
        self.calls.append(prompt_id)
        return LlmAnswer(data=None, fallback_reason=self.reason)


class FakeLlmClient:
    """Serves canned answers, one per call, then falls back to "no answer left"."""

    def __init__(self, answers: Optional[Sequence[LlmAnswer]] = None,
                 mode: LlmMode = LlmMode.LOCAL):
        self.mode = mode
        self._answers = list(answers or [])
        self.calls: list[tuple[str, int]] = []

    def complete_json(
        self, prompt_id: str, payload: Mapping[str, Any], *, attempt: int = 1
    ) -> LlmAnswer:
        self.calls.append((prompt_id, attempt))
        if not self._answers:
            return LlmAnswer(data=None, fallback_reason="no canned answer left")
        return self._answers.pop(0)


class FakeExporter:
    """Writes nothing on disk, but computes a real SHA-256 so that determinism tests
    (the same payload gives the same hash) are meaningful."""

    def __init__(self):
        self.exports: list[tuple[str, ExportKind]] = []

    def export(self, scan_id: str, kind: ExportKind, payload: Any) -> Artifact:
        blob = repr(payload).encode("utf-8")
        self.exports.append((scan_id, kind))
        return Artifact(
            kind=kind,
            path=f"memory://{scan_id}/{kind.value.lower()}",
            sha256=hashlib.sha256(blob).hexdigest(),
            size_bytes=len(blob),
        )


class FakeScanRepository:
    """In-memory store. Keeps the order of statuses so a test can check the lifecycle
    QUEUED, RUNNING, ... without a database."""

    def __init__(self):
        self.statuses: list[tuple[str, RunStatus]] = []
        self.stages: dict[tuple[str, str], Any] = {}
        self.events: list[TraceEvent] = []
        self.errors: list[NodeError] = []
        self.heartbeats: list[tuple[str, datetime]] = []

    def set_status(self, scan_id: str, status: RunStatus) -> None:
        self.statuses.append((scan_id, status))

    def save_stage(self, scan_id: str, stage: str, payload: Any) -> None:
        self.stages[(scan_id, stage)] = payload

    def append_events(self, scan_id: str, events: Sequence[TraceEvent]) -> None:
        self.events.extend(events)

    def append_errors(self, scan_id: str, errors: Sequence[NodeError]) -> None:
        self.errors.extend(errors)

    def heartbeat(self, scan_id: str, at: datetime) -> None:
        self.heartbeats.append((scan_id, at))

    @property
    def last_status(self) -> Optional[RunStatus]:
        return self.statuses[-1][1] if self.statuses else None


class FakeToolRunner:
    """Serves canned results per executable. Refuses anything it was not given, the
    way the real runner refuses anything outside its allow-list."""

    def __init__(self, results: Optional[Mapping[str, ToolResult]] = None):
        self._results = dict(results or {})
        self.runs: list[tuple[str, tuple[str, ...]]] = []

    def run(
        self, executable: str, args: Sequence[str], *, timeout_s: float = 60.0
    ) -> ToolResult:
        self.runs.append((executable, tuple(args)))
        if executable in self._results:
            return self._results[executable]
        return ToolResult(
            executable=executable, args=tuple(args), exit_code=127,
            stderr=f"{executable} is not allowed in this test runner",
        )


def fake_toolbox(**over: Any) -> Toolbox:
    """A toolbox where nothing reaches the outside world. Pass any port to replace it:
    `fake_toolbox(llm=FakeLlmClient([...]))`."""
    base: dict[str, Any] = dict(
        clock=FakeClock(),
        llm=OffLlmClient(),
        exporter=FakeExporter(),
        repository=FakeScanRepository(),
        runner=FakeToolRunner(),
        sources={},
        enrichments={},
    )
    base.update(over)
    return Toolbox(**base)
