"""Ports: the interfaces through which nodes reach the outside world.

Why they exist (docs/step10_project_structure.md section 4): the architecture test
forbids `agents` from importing `reporting`, `storage` or `tools`. A node that must
produce a PDF therefore calls `toolbox.exporter.export(...)`, an interface declared
here; `worker/wiring.py` is the only place that plugs the real implementation in, and
tests plug fakes in. That is what makes it possible to run the whole graph with no
network, no LLM and no API key.

Two kinds of object live here:
- `Protocol` classes: the interfaces themselves. They describe behaviour, they are not
  base classes: any object with the right methods satisfies them (structural typing).
- frozen dataclasses: small transport objects exchanged with a port (`ToolResult`,
  `LlmAnswer`, `Artifact`). They are deliberately NOT Pydantic contracts, because they
  describe a call, not a result of the analysis.

Scope discipline: seven ports, no more, and one to three methods each. Signatures are
the minimum the graph needs today; refining one when its tool is implemented (E1, E3,
E7, E10) is a deliberate decision, to be recorded in this docstring.

Secrets: no port carries a key. API keys are injected into the concrete clients at
wiring time and never appear in the `Toolbox`, in the graph state or in a trace.
"""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional, Protocol, runtime_checkable

from agenticsbom.runtime.contracts import (
    LlmMode,
    NodeError,
    RunStatus,
    SourceRawResult,
    TraceEvent,
)
from agenticsbom.schemas import (
    EnrichmentSource,
    EPSSData,
    KEVData,
    QuerySource,
    SourceAvailability,
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


# ------------------------------------------------------- transport objects
class ExportKind(str, Enum):
    """What `a5_export` can produce. Each one is recorded in the artifacts table."""
    SCAN_JSON = "SCAN_JSON"
    CYCLONEDX_SBOM = "CYCLONEDX_SBOM"
    REPORT_PDF = "REPORT_PDF"
    VEX = "VEX"


@dataclass(frozen=True)
class Artifact:
    """A file produced by the run, identified by its content hash (step 9 section 9)."""
    kind: ExportKind
    path: str
    sha256: str
    size_bytes: int

    def __post_init__(self) -> None:
        if not _SHA256_RE.fullmatch(self.sha256):
            raise ValueError("sha256 must be 64 lowercase hex characters")
        if self.size_bytes < 0:
            raise ValueError("size_bytes cannot be negative")
        if not self.path:
            raise ValueError("an artifact needs a path")


@dataclass(frozen=True)
class ToolResult:
    """Outcome of one external tool run (syft, grype). The output is untrusted data:
    the caller validates it with Pydantic before using it."""
    executable: str
    args: tuple[str, ...]
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_s: float = 0.0
    timed_out: bool = False
    output_truncated: bool = False

    def __post_init__(self) -> None:
        if self.timed_out and self.exit_code == 0:
            raise ValueError("a run that timed out did not succeed")

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


@dataclass(frozen=True)
class LlmAnswer:
    """What an LLM call gives back. `data is None` means no usable answer: the node
    takes its deterministic fallback, which is the normal path in llm_mode=off."""
    data: Optional[dict[str, Any]] = None
    model: Optional[str] = None
    tokens_in: int = 0
    tokens_out: int = 0
    fallback_reason: Optional[str] = None

    def __post_init__(self) -> None:
        if self.data is None and not self.fallback_reason:
            raise ValueError("an empty answer must say why (budget, provider, invalid JSON)")
        if self.data is not None and not self.model:
            raise ValueError("an answer must name the model that produced it")
        if self.tokens_in < 0 or self.tokens_out < 0:
            raise ValueError("token counts cannot be negative")

    @property
    def usable(self) -> bool:
        return self.data is not None


# ------------------------------------------------------------------- ports
@runtime_checkable
class Clock(Protocol):
    """Time, injected. The report must be reproducible and tests deterministic, so no
    module calls `datetime.now()` directly."""

    def now(self) -> datetime: ...


@runtime_checkable
class SourceClient(Protocol):
    """One advisory database or scanner (OSV, NVD, GHSA, Grype).

    `query` returns what the source answered, without the payload: raw advisory texts
    stay in the cache and are re-read with `read_raw` when a parser needs them.
    """

    source: QuerySource

    def query(self, purls: Sequence[str]) -> SourceRawResult: ...

    def read_raw(self, cache_ref: str) -> Mapping[str, Any]: ...

    def availability(self) -> SourceAvailability: ...


@runtime_checkable
class EnrichmentClient(Protocol):
    """EPSS or KEV. An enrichment never creates nor confirms a vulnerability: it only
    adds a priority signal, and absence of data is not absence of risk."""

    source: EnrichmentSource

    def fetch(
        self, cve_ids: Sequence[str]
    ) -> tuple[SourceRawResult, Mapping[str, EPSSData | KEVData]]: ...


@runtime_checkable
class LlmClient(Protocol):
    """The only door to a language model. In llm_mode=off the wiring plugs an
    implementation that always answers `LlmAnswer(data=None, fallback_reason=...)`,
    so no node has to know whether a model is configured."""

    mode: LlmMode

    def complete_json(
        self, prompt_id: str, payload: Mapping[str, Any], *, attempt: int = 1
    ) -> LlmAnswer: ...


@runtime_checkable
class Exporter(Protocol):
    """Produces the run artifacts. Lets `a5_export` stay inside `agents` while the
    rendering code lives in `reporting`."""

    def export(self, scan_id: str, kind: ExportKind, payload: Any) -> Artifact: ...


@runtime_checkable
class ScanRepository(Protocol):
    """Writes the run down, stage by stage, so the dashboard can show partial results
    while the worker is still running (step 8 section 8)."""

    def set_status(self, scan_id: str, status: RunStatus) -> None: ...

    def save_stage(self, scan_id: str, stage: str, payload: Any) -> None: ...

    def append_events(self, scan_id: str, events: Sequence[TraceEvent]) -> None: ...

    def append_errors(self, scan_id: str, errors: Sequence[NodeError]) -> None: ...

    def heartbeat(self, scan_id: str, at: datetime) -> None: ...


@runtime_checkable
class ToolRunner(Protocol):
    """Runs an allow-listed external executable. Arguments are a list, never a shell
    string, and the analysed project's own code is never executed."""

    def run(
        self, executable: str, args: Sequence[str], *, timeout_s: float = 60.0
    ) -> ToolResult: ...


# ----------------------------------------------------------------- toolbox
@dataclass(frozen=True)
class Toolbox:
    """Every tool a node may use, in one injected object.

    Frozen on purpose: a node cannot swap a tool while the graph runs. It holds no
    secret: keys live in `config.Settings` and are given to the concrete clients when
    `worker/wiring.py` builds them.
    """
    clock: Clock
    llm: LlmClient
    exporter: Exporter
    repository: ScanRepository
    runner: ToolRunner
    sources: Mapping[QuerySource, SourceClient] = field(default_factory=dict)
    enrichments: Mapping[EnrichmentSource, EnrichmentClient] = field(default_factory=dict)

    def source_for(self, source: QuerySource) -> Optional[SourceClient]:
        """None when the source is not enabled: callers must handle its absence
        instead of assuming every source is available."""
        return self.sources.get(source)

    def enrichment_for(self, source: EnrichmentSource) -> Optional[EnrichmentClient]:
        return self.enrichments.get(source)

    def enabled_sources(self) -> list[QuerySource]:
        return list(self.sources)


__all__ = [
    "ExportKind", "Artifact", "ToolResult", "LlmAnswer",
    "Clock", "SourceClient", "EnrichmentClient", "LlmClient",
    "Exporter", "ScanRepository", "ToolRunner", "Toolbox",
]
