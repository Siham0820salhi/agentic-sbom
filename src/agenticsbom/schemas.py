"""AgenticSBOM data contracts (Pydantic v2).

Rules enforced here:
- extra="forbid": any unexpected field in an LLM output is rejected.
- Unknown stays unknown (None / UNKNOWN); nothing is guessed.
- A reachability state must carry the evidence it requires.
- Counting databases never produces a confidence score.
- LLM outputs are cross-checked against the input they were given
  (see the check_* functions at the bottom).
"""
from __future__ import annotations

import re
from datetime import datetime
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------- enums
class Ecosystem(str, Enum):
    PYPI = "pypi"
    NPM = "npm"
    DEB = "deb"
    OTHER = "other"


class DependencyType(str, Enum):
    DIRECT = "DIRECT"
    TRANSITIVE = "TRANSITIVE"
    UNKNOWN = "UNKNOWN"


class Scope(str, Enum):
    RUNTIME = "RUNTIME"
    DEVELOPMENT = "DEVELOPMENT"
    OPTIONAL = "OPTIONAL"
    UNKNOWN = "UNKNOWN"


class SBOMQuality(str, Enum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"


class Source(str, Enum):
    OSV = "OSV"
    NVD = "NVD"
    GHSA = "GHSA"
    GRYPE = "GRYPE"
    EPSS = "EPSS"
    KEV = "KEV"


class SourceStatus(str, Enum):
    OK = "OK"
    PARTIAL = "PARTIAL"
    RATE_LIMITED = "RATE_LIMITED"
    UNAVAILABLE = "UNAVAILABLE"
    SKIPPED = "SKIPPED"


class CPEStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    NEEDS_VERIFICATION = "NEEDS_VERIFICATION"
    REJECTED = "REJECTED"


class VerificationLevel(str, Enum):
    """Set by code (installed version checked against ranges). Never derived
    from the number of sources."""
    VERIFIED = "VERIFIED"
    NEEDS_VERIFICATION = "NEEDS_VERIFICATION"
    UNVERIFIED = "UNVERIFIED"


class ReachabilityStatus(str, Enum):
    REACHABLE = "REACHABLE"
    NOT_DEMONSTRATED = "NOT_DEMONSTRATED"
    UNKNOWN = "UNKNOWN"
    POTENTIALLY_USED = "POTENTIALLY_USED"


class AnalysisLevel(str, Enum):
    PACKAGE_LEVEL = "PACKAGE_LEVEL"
    FUNCTION_LEVEL = "FUNCTION_LEVEL"


class SymbolValidation(str, Enum):
    VALIDATED = "VALIDATED"
    HYPOTHESIS = "HYPOTHESIS"
    REJECTED = "REJECTED"


class RiskPriority(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class Difficulty(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    UNKNOWN = "UNKNOWN"


class UpdateType(str, Enum):
    PATCH = "PATCH"
    MINOR = "MINOR"
    MAJOR = "MAJOR"
    UNKNOWN = "UNKNOWN"


class Strategy(str, Enum):
    UPGRADE_DIRECT = "UPGRADE_DIRECT"
    UPGRADE_PARENT = "UPGRADE_PARENT"
    OVERRIDE = "OVERRIDE"
    REPLACE = "REPLACE"
    NO_FIX_AVAILABLE = "NO_FIX_AVAILABLE"
    MANUAL_REVIEW = "MANUAL_REVIEW"


# ------------------------------------------------------------- Agent 1 data
class Component(Strict):
    purl: str = Field(pattern=r"^pkg:[a-z]+/.+")
    name: str
    version: Optional[str] = None
    version_exact: bool = False
    ecosystem: Ecosystem
    dependency_type: DependencyType = DependencyType.UNKNOWN
    scope: Scope = Scope.UNKNOWN
    parent_purls: list[str] = Field(default_factory=list)
    depth: Optional[int] = Field(default=None, ge=0)
    origin_file: Optional[str] = None  # file that justifies this component
    uncertain_provenance: bool = False

    @model_validator(mode="after")
    def _exact_needs_version(self):
        if self.version_exact and not self.version:
            raise ValueError("version_exact=True requires a version")
        return self


class SBOMQualityReport(Strict):
    status: SBOMQuality
    justification: str = Field(min_length=10)
    files_detected: list[str] = Field(default_factory=list)
    files_missing: list[str] = Field(default_factory=list)
    lockfile_present: bool
    n_components: int = Field(ge=0)
    n_direct: int = Field(ge=0)
    n_transitive: int = Field(ge=0)
    n_exact_versions: int = Field(ge=0)
    n_unknown_versions: int = Field(ge=0)
    limitations: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _coherent(self):
        if self.n_direct + self.n_transitive > self.n_components:
            raise ValueError("direct + transitive exceeds n_components")
        if self.status == SBOMQuality.COMPLETE and self.n_unknown_versions > 0:
            raise ValueError("COMPLETE is impossible with unknown versions")
        return self


class SBOMResult(Strict):
    components: list[Component]
    edges: list[tuple[str, str]] = Field(default_factory=list)  # (parent, child)
    cyclonedx_path: Optional[str] = None
    quality: SBOMQualityReport
    resolution_log: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _edges_known(self):
        known = {c.purl for c in self.components}
        for parent, child in self.edges:
            if parent not in known and parent != "root":
                raise ValueError(f"edge parent unknown: {parent}")
            if child not in known:
                raise ValueError(f"edge child unknown: {child}")
        return self


# ------------------------------------------------------------- Agent 2 data
class CVSSScore(Strict):
    score: float = Field(ge=0, le=10)
    version: Literal["2.0", "3.0", "3.1", "4.0"]
    vector: str
    source: str
    retrieved_at: Optional[datetime] = None


class AffectedRange(Strict):
    range_type: Literal["ECOSYSTEM", "SEMVER", "GIT"]
    introduced: Optional[str] = None
    fixed: Optional[str] = None
    last_affected: Optional[str] = None
    source: Source


class CPEMatch(Strict):
    cpe: str
    status: CPEStatus
    evidence: list[str] = Field(default_factory=list)


class SourceRecord(Strict):
    source: Source
    advisory_id: str
    aliases: list[str] = Field(default_factory=list)
    upstream_origin: Optional[str] = None  # None = unknown, say so explicitly
    references: list[str] = Field(default_factory=list)
    retrieved_at: Optional[datetime] = None


class Contradiction(Strict):
    field: str
    source_a: Source
    value_a: str
    source_b: Source
    value_b: str
    note: Optional[str] = None


class Vulnerability(Strict):
    vuln_id: str
    cve_id: Optional[str] = None
    ghsa_id: Optional[str] = None
    osv_id: Optional[str] = None
    aliases: list[str] = Field(default_factory=list)
    purl: str
    package: str
    ecosystem: Ecosystem
    installed_version: Optional[str] = None
    source_records: list[SourceRecord] = Field(min_length=1)
    affected_ranges: list[AffectedRange] = Field(default_factory=list)
    fixed_versions: list[str] = Field(default_factory=list)
    cvss: list[CVSSScore] = Field(default_factory=list)  # never overwritten
    epss: Optional[float] = Field(default=None, ge=0, le=1)
    in_kev: Optional[bool] = None  # None = KEV data unavailable
    cpe_matches: list[CPEMatch] = Field(default_factory=list)
    contradictions: list[Contradiction] = Field(default_factory=list)
    verification_level: VerificationLevel
    missing_info: list[str] = Field(default_factory=list)

    @field_validator("cve_id")
    @classmethod
    def _cve_format(cls, v):
        if v is not None and not re.fullmatch(r"CVE-\d{4}-\d{4,}", v):
            raise ValueError("invalid CVE id")
        return v

    @field_validator("ghsa_id")
    @classmethod
    def _ghsa_format(cls, v):
        if v is not None and not re.fullmatch(r"GHSA(-[a-z0-9]{4}){3}", v):
            raise ValueError("invalid GHSA id")
        return v

    # Descriptive counts only. They are NOT a confidence score.
    @property
    def databases_returned(self) -> int:
        return len({r.source for r in self.source_records})

    @property
    def independent_origins_known(self) -> int:
        return len({r.upstream_origin for r in self.source_records if r.upstream_origin})

    @property
    def some_origin_unknown(self) -> bool:
        return any(r.upstream_origin is None for r in self.source_records)


class SourceAvailability(Strict):
    source: Source
    status: SourceStatus
    detail: Optional[str] = None
    n_calls: int = Field(default=0, ge=0)
    cache_hits: int = Field(default=0, ge=0)


class VulnerabilityResult(Strict):
    vulnerabilities: list[Vulnerability]
    availability: list[SourceAvailability]
    sbom_quality: SBOMQuality

    @property
    def coverage_partial(self) -> bool:
        return any(a.status != SourceStatus.OK for a in self.availability) or (
            self.sbom_quality != SBOMQuality.COMPLETE
        )


# ------------------------------------------------------------- Agent 3 data
class Evidence(Strict):
    kind: Literal["IMPORT", "CALL", "PARENT_IMPORT", "CHILD_IMPORT_IN_PARENT", "DEPENDENCY_PATH"]
    file: Optional[str] = None
    line: Optional[int] = Field(default=None, ge=1)
    snippet: Optional[str] = Field(default=None, max_length=200)
    detail: str


class SymbolCandidate(Strict):
    symbol: str
    origin: Literal["ADVISORY_TEXT", "FIX_DIFF", "LLM_HYPOTHESIS"]
    origin_quote: Optional[str] = Field(default=None, max_length=200)
    validation: SymbolValidation = SymbolValidation.HYPOTHESIS
    validation_method: Optional[str] = None

    @model_validator(mode="after")
    def _validated_needs_proof(self):
        if self.validation == SymbolValidation.VALIDATED:
            if not self.validation_method or not self.origin_quote:
                raise ValueError("VALIDATED requires validation_method and origin_quote")
        return self


class ReachabilityFinding(Strict):
    vuln_id: str
    purl: str
    status: ReachabilityStatus
    level: AnalysisLevel
    symbol: Optional[SymbolCandidate] = None
    dependency_paths: list[list[str]] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    confidence: Literal["LOW", "MEDIUM", "HIGH"]
    confidence_justification: str = Field(min_length=10)
    llm_assisted: bool = False

    @model_validator(mode="after")
    def _evidence_rules(self):
        validated = (
            self.symbol is not None and self.symbol.validation == SymbolValidation.VALIDATED
        )
        fn = self.level == AnalysisLevel.FUNCTION_LEVEL
        s = self.status
        if s == ReachabilityStatus.REACHABLE:
            if not self.evidence:
                raise ValueError("REACHABLE requires evidence")
            if fn and not validated:
                raise ValueError("FUNCTION_LEVEL REACHABLE requires a VALIDATED symbol")
        if s == ReachabilityStatus.POTENTIALLY_USED and fn:
            raise ValueError("POTENTIALLY_USED is a PACKAGE_LEVEL state")
        if s == ReachabilityStatus.NOT_DEMONSTRATED and fn and not validated:
            raise ValueError("FUNCTION_LEVEL NOT_DEMONSTRATED requires a VALIDATED symbol")
        if s in (ReachabilityStatus.NOT_DEMONSTRATED, ReachabilityStatus.UNKNOWN):
            if not self.limitations:
                raise ValueError(f"{s.value} requires stated limitations")
        return self


# ------------------------------------------------------------- Agent 4 data
class RemediationItem(Strict):
    vuln_id: str
    purl: str
    current_version: Optional[str] = None
    recommended_version: Optional[str] = None
    update_type: UpdateType
    strategy: Strategy
    proposed_commands: list[str] = Field(default_factory=list)
    executed: Literal[False] = False  # commands are NEVER executed by the system
    risk_priority: RiskPriority
    priority_rule: str  # id of the deterministic rule that produced the priority
    difficulty: Difficulty
    justification: str = Field(min_length=10)
    recommended_tests: list[str] = Field(default_factory=list)
    requires_human_validation: bool

    @model_validator(mode="after")
    def _strategy_rules(self):
        if self.strategy == Strategy.NO_FIX_AVAILABLE:
            if self.recommended_version is not None or not self.requires_human_validation:
                raise ValueError("NO_FIX_AVAILABLE: no version, human validation required")
        elif self.strategy != Strategy.MANUAL_REVIEW and not self.recommended_version:
            raise ValueError("this strategy requires recommended_version")
        return self


# ------------------------------------------------------------- Agent 5 data
class ReportFact(Strict):
    fact_id: str = Field(pattern=r"^[a-z0-9_.\-]+$")
    label: str
    value: str | int | float
    unit: Optional[str] = None
    source_ref: str  # table / computation that produced the value


# ------------------------------------------------------ LLM output contracts
class A1Action(str, Enum):
    USE_LOCKFILE = "USE_LOCKFILE"
    USE_MANIFEST_ONLY = "USE_MANIFEST_ONLY"
    RUN_CONTROLLED_RESOLUTION = "RUN_CONTROLLED_RESOLUTION"
    RUN_SYFT_FALLBACK = "RUN_SYFT_FALLBACK"
    STOP_INSUFFICIENT_DATA = "STOP_INSUFFICIENT_DATA"


class A1Decision(Strict):
    action: A1Action
    ecosystem: Ecosystem
    chosen_file: Optional[str] = None
    conflicts: list[str] = Field(default_factory=list)
    requires_user_approval: bool
    reason: str = Field(min_length=10, max_length=600)

    @model_validator(mode="after")
    def _rules(self):
        if self.action == A1Action.USE_LOCKFILE and not self.chosen_file:
            raise ValueError("USE_LOCKFILE requires chosen_file")
        if self.action == A1Action.RUN_CONTROLLED_RESOLUTION and not self.requires_user_approval:
            raise ValueError("controlled resolution requires user approval")
        return self


class A2Issue(Strict):
    vuln_id: str
    issue_type: Literal[
        "RANGE_MISMATCH", "FIXED_VERSION_MISMATCH", "SEVERITY_MISMATCH",
        "ALIAS_CONFLICT", "CPE_UNCERTAIN", "ORIGIN_UNKNOWN", "OTHER",
    ]
    description: str = Field(min_length=10, max_length=500)
    sources_involved: list[Source] = Field(min_length=1)
    needs_verification: bool


class A2Reconciliation(Strict):
    issues: list[A2Issue] = Field(default_factory=list)
    coverage_notes: list[str] = Field(default_factory=list)


class A3Candidate(Strict):
    symbol: str = Field(min_length=1, max_length=200)
    origin: Literal["ADVISORY_TEXT", "FIX_DIFF"]
    origin_quote: str = Field(min_length=3, max_length=200)  # must be verbatim input
    rationale: str = Field(max_length=300)


class A3SymbolProposals(Strict):
    candidates: list[A3Candidate] = Field(default_factory=list, max_length=5)
    give_up: bool
    give_up_reason: Optional[str] = None

    @model_validator(mode="after")
    def _rules(self):
        if self.give_up and self.candidates:
            raise ValueError("give_up=True is incompatible with candidates")
        if self.give_up and not self.give_up_reason:
            raise ValueError("give_up requires a reason")
        if not self.give_up and not self.candidates:
            raise ValueError("either propose candidates or give up")
        return self


class A4Choice(Strict):
    vuln_id: str
    chosen_candidate_id: Optional[str] = None  # None = no safe option
    justification: str = Field(min_length=10, max_length=600)
    rejected: dict[str, str] = Field(default_factory=dict)  # candidate_id -> reason
    requires_human_validation: bool


class A5Section(Strict):
    section_id: str
    text_fr: str = Field(min_length=1)
    fact_ids_used: list[str] = Field(default_factory=list)


# ------------------------------------------------- cross-checks vs the input
def check_a2_against_input(out: A2Reconciliation, known_vuln_ids: set[str]) -> list[str]:
    return [
        f"unknown vuln_id in LLM output: {i.vuln_id}"
        for i in out.issues
        if i.vuln_id not in known_vuln_ids
    ]


def check_a3_quotes(out: A3SymbolProposals, untrusted_texts: list[str]) -> list[str]:
    """Each quote must appear verbatim in the advisory/diff text we supplied,
    and the symbol must appear inside its own quote."""
    errors = []
    corpus = "\n".join(untrusted_texts)
    for c in out.candidates:
        if c.origin_quote not in corpus:
            errors.append(f"quote not found in input for symbol {c.symbol!r}")
        if c.symbol not in c.origin_quote:
            errors.append(f"symbol {c.symbol!r} not contained in its quote")
    return errors


def check_a4_against_candidates(out: A4Choice, candidate_ids: set[str]) -> list[str]:
    errors = []
    if out.chosen_candidate_id is not None and out.chosen_candidate_id not in candidate_ids:
        errors.append(f"chosen candidate does not exist: {out.chosen_candidate_id}")
    errors += [f"rejected id unknown: {k}" for k in out.rejected if k not in candidate_ids]
    return errors


_PLACEHOLDER = re.compile(r"\{\{([a-z0-9_.\-]+)\}\}")
_ADVISORY_ID = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[a-z0-9]{4}){3})\b")


def check_a5_text(
    out: A5Section, known_fact_ids: set[str], known_advisory_ids: set[str]
) -> list[str]:
    """The narrator may not write numbers: values arrive through {{fact_id}}
    placeholders resolved by code. Identifiers must exist in our data."""
    errors = []
    text = out.text_fr
    for ph in _PLACEHOLDER.findall(text):
        if ph not in known_fact_ids:
            errors.append(f"unknown placeholder: {ph}")
    text = _PLACEHOLDER.sub("", text)
    for adv in _ADVISORY_ID.findall(text):
        if adv not in known_advisory_ids:
            errors.append(f"unknown advisory id: {adv}")
    text = _ADVISORY_ID.sub("", text)
    if re.search(r"\d", text):
        errors.append("raw digits in narrative: use {{fact_id}} placeholders")
    return errors
