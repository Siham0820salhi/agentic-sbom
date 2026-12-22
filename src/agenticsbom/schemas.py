"""AgenticSBOM data contracts (Pydantic v2), version 2.

Rules enforced here (structural validation only; heavy logic lives in services/):
- extra="forbid": any unexpected field in an LLM output is rejected.
- Unknown stays unknown (None / UNKNOWN); nothing is guessed or invented.
- A reachability state must carry the evidence it requires.
- A symbol is VALIDATED only with technical checks, never with a quote alone.
- Counting databases never produces a confidence score.
- Commands are proposed, never executed, and must match a strict allow-list.
- LLM outputs are cross-checked against the input they were given
  (check_* functions at the bottom; they will move to their services later).
"""
from __future__ import annotations

import re
from collections import Counter
from datetime import date, datetime
from enum import Enum
from typing import Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ROOT = "root"  # sentinel parent of directly declared dependencies in edges
PLACEHOLDER_RE = re.compile(r"\{\{([a-z0-9_.\-]+)\}\}")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------- enums
class TargetType(str, Enum):
    """What is analyzed. Docker is a TARGET, never a package ecosystem."""
    REPOSITORY = "REPOSITORY"
    DOCKER_IMAGE = "DOCKER_IMAGE"

class TargetEnvironment(Strict):
    """Execution environment targeted by the dependency analysis."""

    python_version: str = Field(
        pattern=r"^\d+\.\d+(?:\.\d+)?$",
        description="Target Python version, for example 3.8 or 3.11.9",
    )

class Ecosystem(str, Enum):
    """Package ecosystems only (a Docker image contains deb/apk/pypi/npm packages)."""
    PYPI = "pypi"
    NPM = "npm"
    DEB = "deb"
    APK = "apk"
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


class AdvisorySource(str, Enum):
    """Databases that publish or redistribute advisories (NOT independent of each other)."""
    OSV = "OSV"
    NVD = "NVD"
    GHSA = "GHSA"


class ScannerTool(str, Enum):
    """Scanners that consume advisory feeds. Not an additional database."""
    GRYPE = "GRYPE"


class EnrichmentSource(str, Enum):
    """Priority-signal sources. They never create or confirm a vulnerability."""
    EPSS = "EPSS"
    KEV = "KEV"


QuerySource = Union[AdvisorySource, ScannerTool]
AnySource = Union[AdvisorySource, ScannerTool, EnrichmentSource]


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
    """Set by code after a deterministic version check; never from a source count."""
    VERIFIED = "VERIFIED"
    NEEDS_VERIFICATION = "NEEDS_VERIFICATION"
    UNVERIFIED = "UNVERIFIED"


class VersionCheckStatus(str, Enum):
    AFFECTED = "AFFECTED"
    NOT_AFFECTED = "NOT_AFFECTED"
    UNDETERMINED = "UNDETERMINED"


class ReachabilityStatus(str, Enum):
    # NOT_AFFECTED deliberately does not exist here.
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


_NO_VERSION_STRATEGIES = {Strategy.NO_FIX_AVAILABLE, Strategy.MANUAL_REVIEW}


# =================================================================== AGENT 1
class AnalysisTarget(Strict):
    target_type: TargetType
    location: str = Field(min_length=1) # path, or image reference for Docker
    image_digest: Optional[str] = None
    environment: Optional[TargetEnvironment] = None
    resolution_mode: Literal["selected", "all_variants"] = "selected"
    @field_validator("image_digest")
    @classmethod
    def _digest(cls, v):
        if v is not None and not re.fullmatch(r"sha256:[0-9a-f]{64}", v):
            raise ValueError("image_digest must look like sha256:<64 hex>")
        return v

class Component(Strict):
    """The PURL is the stable identifier (uniqueness is enforced in SBOMResult).
    A CycloneDX bom-ref will be derived from it at export time."""
    purl: str = Field(pattern=r"^pkg:[a-z0-9.+\-]+/.+")
    name: str
    version: Optional[str] = None
    version_exact: bool = False
    ecosystem: Ecosystem
    dependency_type: DependencyType = DependencyType.UNKNOWN
    scope: Scope = Scope.UNKNOWN
    parent_purls: list[str] = Field(default_factory=list)  # component parents only
    depth: Optional[int] = Field(default=None, ge=0)
    origin_file: Optional[str] = None
    uncertain_provenance: bool = False

    @model_validator(mode="after")
    def _rules(self):
        if self.version_exact and not self.version:
            raise ValueError("version_exact=True requires a version")
        if len(self.parent_purls) != len(set(self.parent_purls)):
            raise ValueError("duplicate parent_purls")
        if self.purl in self.parent_purls:
            raise ValueError("a component cannot be its own parent")
        if self.depth is not None:
            if self.dependency_type == DependencyType.DIRECT and self.depth != 1:
                raise ValueError("DIRECT dependency must have depth 1")
            if self.dependency_type == DependencyType.TRANSITIVE and self.depth < 2:
                raise ValueError("TRANSITIVE dependency must have depth >= 2")
            if self.dependency_type == DependencyType.UNKNOWN:
                raise ValueError("depth must be None when dependency_type is UNKNOWN")
        return self


class SBOMQualityReport(Strict):
    status: SBOMQuality
    justification: str = Field(min_length=10)
    files_detected: list[str] = Field(default_factory=list)
    files_missing: list[str] = Field(default_factory=list)
    lockfile_present: bool  # informative only: never sufficient for COMPLETE
    n_components: int = Field(ge=0)
    n_direct: int = Field(ge=0)
    n_transitive: int = Field(ge=0)
    n_unknown_dependency_type: int = Field(ge=0)
    n_exact_versions: int = Field(ge=0)
    n_unknown_versions: int = Field(ge=0)
    n_uncertain_provenance: int = Field(default=0, ge=0)
    completeness_evidence: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _coherent(self):
        if self.n_direct + self.n_transitive + self.n_unknown_dependency_type != self.n_components:
            raise ValueError("direct + transitive + unknown types must equal n_components")
        if self.n_exact_versions + self.n_unknown_versions > self.n_components:
            raise ValueError("exact + unknown versions exceed n_components")
        any_unknown = (
            self.n_unknown_versions > 0
            or self.n_unknown_dependency_type > 0
            or self.n_uncertain_provenance > 0
        )
        if self.status == SBOMQuality.COMPLETE:
            if any_unknown or self.n_exact_versions != self.n_components:
                raise ValueError(
                    "COMPLETE requires every version exact, no unknown dependency type "
                    "and no uncertain provenance"
                )
            if not self.completeness_evidence:
                raise ValueError("COMPLETE requires completeness_evidence (a lockfile alone is not enough)")
        if self.status == SBOMQuality.PARTIAL and not (any_unknown or self.limitations):
            raise ValueError("PARTIAL must be explained by unknowns or limitations")
        if self.status == SBOMQuality.INSUFFICIENT_DATA and not self.limitations:
            raise ValueError("INSUFFICIENT_DATA requires limitations")
        return self


def _find_cycle(edges: list[tuple[str, str]]) -> Optional[list[str]]:
    graph: dict[str, list[str]] = {}
    for parent, child in edges:
        if parent != ROOT:
            graph.setdefault(parent, []).append(child)
    state: dict[str, int] = {}  # 1 = on current path, 2 = done
    for start in list(graph):
        if state.get(start):
            continue
        path = [start]
        state[start] = 1
        stack = [(start, iter(graph.get(start, [])))]
        while stack:
            node, it = stack[-1]
            for nxt in it:
                st = state.get(nxt, 0)
                if st == 1:
                    return path[path.index(nxt):] + [nxt]
                if st == 0:
                    state[nxt] = 1
                    path.append(nxt)
                    stack.append((nxt, iter(graph.get(nxt, []))))
                    break
            else:
                state[node] = 2
                path.pop()
                stack.pop()
    return None


class ConditionalEdge(Strict):
    """A dependency relation that is valid only under explicit conditions."""

    parent_purl: str
    child_purl: str
    resolution_markers: list[str] = Field(default_factory=list)
    parent_markers: list[str] = Field(default_factory=list)
    dependency_marker: Optional[str] = None
    child_markers: list[str] = Field(default_factory=list)


class SBOMResult(Strict):
    target: AnalysisTarget
    components: list[Component]
    edges: list[tuple[str, str]] = Field(default_factory=list)  # (parent|ROOT, child)
    cyclonedx_path: Optional[str] = None
    quality: SBOMQualityReport
    resolution_log: list[str] = Field(default_factory=list)
    cycles_acknowledged: bool = False
    resolution_mode: Literal["selected", "all_variants"] = "selected"
    conditional_edges: list[ConditionalEdge] = Field(default_factory=list)

    @model_validator(mode="after")
    def _graph(self):
        purls = [c.purl for c in self.components]
        dups = [p for p, n in Counter(purls).items() if n > 1]
        if dups:
            raise ValueError(f"duplicate PURL: {dups}")
        known = set(purls)
        if self.resolution_mode == "all_variants":
              if self.edges:
                raise ValueError(
                    "all_variants mode cannot contain unconditional edges"
                )

              if self.quality.status != SBOMQuality.PARTIAL:
                raise ValueError(
                    "all_variants mode requires PARTIAL quality"
                )

              if not self.quality.limitations:
                raise ValueError(
                    "all_variants mode requires explicit quality limitations"
                )

              for component in self.components:
                if component.dependency_type != DependencyType.UNKNOWN:
                    raise ValueError(
                        "all_variants mode requires UNKNOWN dependency types"
                    )
                if component.parent_purls:
                    raise ValueError(
                        "all_variants mode cannot contain unconditional parent_purls"
                    )
                if component.depth is not None:
                    raise ValueError(
                        "all_variants mode requires depth=None"
                    )

              for edge in self.conditional_edges:
                if edge.child_purl not in known:
                    raise ValueError(
                        f"unknown child in conditional edge: {edge.child_purl}"
                    )
                if edge.parent_purl != ROOT and edge.parent_purl not in known:
                    raise ValueError(
                        f"unknown parent in conditional edge: {edge.parent_purl}"
                    )
                if edge.parent_purl == edge.child_purl:
                    raise ValueError(
                        f"self-loop in conditional edge: {edge.child_purl}"
                    )

              return self

        if self.conditional_edges:
            raise ValueError(
                "selected mode cannot contain conditional_edges"
            )
        dup_edges = [e for e, n in Counter(self.edges).items() if n > 1]
        if dup_edges:
            raise ValueError(f"duplicate edges: {dup_edges}")
        known = set(purls)
        incoming: dict[str, set[str]] = {p: set() for p in known}
        root_children: set[str] = set()
        for parent, child in self.edges:
            if child not in known:
                raise ValueError(f"unknown child in edge: {child}")
            if parent != ROOT and parent not in known:
                raise ValueError(f"unknown parent in edge: {parent}")
            if parent == child:
                raise ValueError(f"self-loop on {child}")
            if parent == ROOT:
                root_children.add(child)
            else:
                incoming[child].add(parent)
        for c in self.components:
            if set(c.parent_purls) != incoming[c.purl]:
                raise ValueError(f"parent_purls of {c.purl} disagree with edges")
            expected = (
                DependencyType.DIRECT if c.purl in root_children
                else DependencyType.TRANSITIVE if incoming[c.purl]
                else DependencyType.UNKNOWN
            )
            if c.dependency_type != expected:
                raise ValueError(
                    f"dependency_type of {c.purl} is {c.dependency_type.value}, edges imply {expected.value}"
                )
        cycle = _find_cycle(self.edges)
        if cycle and not self.cycles_acknowledged:
            raise ValueError(f"dependency cycle detected: {cycle}")
        if self.cycles_acknowledged:
            if not cycle:
                raise ValueError("cycles_acknowledged=True but no cycle exists")
            if not self.quality.limitations:
                raise ValueError("acknowledged cycles must be listed in quality.limitations")
        q = self.quality
        n = len(self.components)
        counts = Counter(c.dependency_type for c in self.components)
        expected_q = {
            "n_components": n,
            "n_direct": counts[DependencyType.DIRECT],
            "n_transitive": counts[DependencyType.TRANSITIVE],
            "n_unknown_dependency_type": counts[DependencyType.UNKNOWN],
            "n_exact_versions": sum(c.version_exact for c in self.components),
            "n_unknown_versions": sum(c.version is None for c in self.components),
            "n_uncertain_provenance": sum(c.uncertain_provenance for c in self.components),
        }
        for field, value in expected_q.items():
            if getattr(q, field) != value:
                raise ValueError(f"quality.{field}={getattr(q, field)} but components give {value}")
        return self


class A1Choice(Strict):
    """An inventory option BUILT BY CODE from deterministic priority rules."""
    choice_id: str = Field(pattern=r"^[a-z0-9_]{1,32}$")
    action: Literal[
        "USE_LOCKFILE", "USE_MANIFEST_ONLY", "RUN_CONTROLLED_RESOLUTION",
        "RUN_SYFT_FALLBACK", "STOP_INSUFFICIENT_DATA",
    ]
    ecosystem: Ecosystem
    file: Optional[str] = None
    requires_user_approval: bool = False
    priority_rank: int = Field(ge=1)  # 1 = best, decided by code

    @model_validator(mode="after")
    def _rules(self):
        if self.action == "USE_LOCKFILE" and not self.file:
            raise ValueError("USE_LOCKFILE requires a file")
        if self.action == "RUN_CONTROLLED_RESOLUTION" and not self.requires_user_approval:
            raise ValueError("controlled resolution requires user approval")
        return self


class A1Decision(Strict):
    """LLM output. It picks a choice_id offered by code and never writes a file name
    or an action. Code maps the choice to its action/file."""
    choice_id: str = Field(pattern=r"^[a-z0-9_]{1,32}$")
    conflicts: list[str] = Field(default_factory=list)
    reason: str = Field(min_length=10, max_length=600)


# =================================================================== AGENT 2
class VersionEvent(Strict):
    kind: Literal["introduced", "fixed", "last_affected", "limit"]
    value: str = Field(min_length=1)


class AffectedRange(Strict):
    """An OSV range: an ordered list of events, with its range type preserved."""
    range_type: Literal["ECOSYSTEM", "SEMVER", "GIT"]
    events: list[VersionEvent] = Field(min_length=1)
    source: QuerySource
    repo: Optional[str] = None  # required for GIT ranges

    @model_validator(mode="after")
    def _rules(self):
        if not any(e.kind == "introduced" for e in self.events):
            raise ValueError("a range needs at least one 'introduced' event")
        if self.range_type == "GIT" and not self.repo:
            raise ValueError("GIT ranges require repo")
        return self


class FixedVersion(Strict):
    version: str = Field(min_length=1)
    source: QuerySource
    range_type: Literal["ECOSYSTEM", "SEMVER", "GIT"]


class CVSSScore(Strict):
    score: float = Field(ge=0, le=10)
    version: Literal["2.0", "3.0", "3.1", "4.0"]
    vector: str
    source: str
    retrieved_at: Optional[datetime] = None

    @model_validator(mode="after")
    def _vector_matches_version(self):
        if self.version != "2.0" and not self.vector.startswith(f"CVSS:{self.version}/"):
            raise ValueError("vector prefix does not match CVSS version")
        return self


class EPSSData(Strict):
    score: float = Field(ge=0, le=1)
    percentile: Optional[float] = Field(default=None, ge=0, le=1)
    model_version: Optional[str] = None
    score_date: Optional[date] = None
    retrieved_at: datetime  # provenance is mandatory when the value exists
    source_url: Optional[str] = None


class KEVData(Strict):
    listed: bool
    date_added: Optional[date] = None
    catalog_version: Optional[str] = None
    retrieved_at: datetime
    source_url: Optional[str] = None

    @model_validator(mode="after")
    def _rules(self):
        if not self.listed and self.date_added is not None:
            raise ValueError("date_added requires listed=True")
        return self


class CPEMatch(Strict):
    cpe: str
    status: CPEStatus
    evidence: list[str] = Field(default_factory=list)


class SourceRecord(Strict):
    source: QuerySource  # what we queried
    advisory_id: str
    aliases: list[str] = Field(default_factory=list)
    upstream_origin: Optional[str] = None  # who really published it; None = unknown
    references: list[str] = Field(default_factory=list)
    retrieved_at: Optional[datetime] = None


class Contradiction(Strict):
    field: str
    source_a: QuerySource
    value_a: str
    source_b: QuerySource
    value_b: str
    note: Optional[str] = None

    @model_validator(mode="after")
    def _rules(self):
        if self.source_a == self.source_b:
            raise ValueError("a contradiction involves two different sources")
        if self.value_a == self.value_b:
            raise ValueError("identical values are not a contradiction")
        return self


class VersionCheck(Strict):
    """Result of the deterministic version check (services/version_matcher.py)."""
    status: VersionCheckStatus
    method: str = Field(min_length=1)
    detail: Optional[str] = None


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
    fixed_versions: list[FixedVersion] = Field(default_factory=list)
    cvss: list[CVSSScore] = Field(default_factory=list)  # never overwritten, never invented
    epss: Optional[EPSSData] = None  # None = no data
    kev: Optional[KEVData] = None  # None = no data (not the same as listed=False)
    cpe_matches: list[CPEMatch] = Field(default_factory=list)
    contradictions: list[Contradiction] = Field(default_factory=list)
    version_check: Optional[VersionCheck] = None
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

    @model_validator(mode="after")
    def _rules(self):
        ids = {self.cve_id, self.ghsa_id, self.osv_id, *self.aliases} - {None}
        if self.vuln_id not in ids:
            raise ValueError("vuln_id must be one of cve_id, ghsa_id, osv_id or aliases")
        pairs = [(r.source, r.advisory_id) for r in self.source_records]
        if len(pairs) != len(set(pairs)):
            raise ValueError("duplicate source record")
        fixed = [
            (f.version, f.source, f.range_type)
            for f in self.fixed_versions
        ]
        if len(fixed) != len(set(fixed)):
            raise ValueError("duplicate fixed version for the same source")
        if self.verification_level == VerificationLevel.VERIFIED:
            if self.version_check is None or self.version_check.status != VersionCheckStatus.AFFECTED:
                raise ValueError("VERIFIED requires a version_check with status AFFECTED")
            if not self.installed_version:
                raise ValueError("VERIFIED requires installed_version")
        return self

    # Descriptive counts ONLY. They are not a confidence score.
    @property
    def databases_returned(self) -> int:
        return len({r.source for r in self.source_records})

    @property
    def independent_origins_known(self) -> int:
        """Lower bound: origins that are unknown are not counted."""
        return len({r.upstream_origin for r in self.source_records if r.upstream_origin})

    @property
    def some_origin_unknown(self) -> bool:
        return any(r.upstream_origin is None for r in self.source_records)


class SourceAvailability(Strict):
    source: AnySource
    status: SourceStatus
    detail: Optional[str] = None
    n_calls: int = Field(default=0, ge=0)
    cache_hits: int = Field(default=0, ge=0)


class VulnerabilityResult(Strict):
    vulnerabilities: list[Vulnerability]
    availability: list[SourceAvailability]
    sbom_quality: SBOMQuality

    @model_validator(mode="after")
    def _rules(self):
        keys = [(v.vuln_id, v.purl) for v in self.vulnerabilities]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate vulnerability for the same component")
        srcs = [a.source for a in self.availability]
        if len(srcs) != len(set(srcs)):
            raise ValueError("duplicate availability entry for a source")
        return self

    @property
    def coverage_partial(self) -> bool:
        """Detection coverage: advisory databases and scanners only."""
        detection = [
            a for a in self.availability if not isinstance(a.source, EnrichmentSource)
        ]
        return any(a.status != SourceStatus.OK for a in detection) or (
            self.sbom_quality != SBOMQuality.COMPLETE
        )

    @property
    def enrichment_complete(self) -> bool:
        return all(
            a.status == SourceStatus.OK
            for a in self.availability
            if isinstance(a.source, EnrichmentSource)
        )

    @property
    def no_vulnerability_found_is_conclusive(self) -> bool:
        """'No known vulnerability' never means 'safe' when coverage is partial."""
        return not self.vulnerabilities and not self.coverage_partial


class A2Issue(Strict):
    vuln_id: str
    issue_type: Literal[
        "RANGE_MISMATCH", "FIXED_VERSION_MISMATCH", "SEVERITY_MISMATCH",
        "ALIAS_CONFLICT", "CPE_UNCERTAIN", "ORIGIN_UNKNOWN", "OTHER",
    ]
    description: str = Field(min_length=10, max_length=500)
    sources_involved: list[QuerySource] = Field(min_length=1)
    needs_verification: bool


class A2Reconciliation(Strict):
    """LLM output. It describes discrepancies; it never decides affected/fixed."""
    issues: list[A2Issue] = Field(default_factory=list)
    coverage_notes: list[str] = Field(default_factory=list)


# =================================================================== AGENT 3
class Evidence(Strict):
    kind: Literal[
        "IMPORT", "CALL", "PARENT_IMPORT", "CHILD_IMPORT_IN_PARENT",
        "CALL_IN_PARENT", "DEPENDENCY_PATH",
    ]
    file: Optional[str] = None
    line: Optional[int] = Field(default=None, ge=1)
    snippet: Optional[str] = Field(default=None, max_length=200)
    detail: str

    @model_validator(mode="after")
    def _location(self):
        if self.kind != "DEPENDENCY_PATH" and (not self.file or self.line is None):
            raise ValueError(f"{self.kind} evidence requires file and line")
        return self


class SymbolChecks(Strict):
    """Technical checks done by CODE. The LLM never fills these."""
    exists_in_installed_package: Optional[bool] = None
    existence_method: Optional[str] = None
    linked_to_advisory: Optional[bool] = None
    link_evidence: Optional[str] = None


class SymbolCandidate(Strict):
    candidate_id: str = Field(pattern=r"^[A-Za-z0-9_.:\-]{1,64}$")
    symbol: str = Field(min_length=1)
    origin: Literal["ADVISORY_TEXT", "FIX_DIFF", "LLM_HYPOTHESIS"]
    origin_quote: Optional[str] = Field(default=None, max_length=200)
    validation: SymbolValidation = SymbolValidation.HYPOTHESIS
    checks: SymbolChecks = Field(default_factory=SymbolChecks)
    rejection_reason: Optional[str] = None

    @model_validator(mode="after")
    def _rules(self):
        c = self.checks
        if self.validation == SymbolValidation.VALIDATED:
            if not (c.exists_in_installed_package is True and c.existence_method):
                raise ValueError("VALIDATED requires a technical existence check in the installed package")
            if not (c.linked_to_advisory is True and c.link_evidence):
                raise ValueError("VALIDATED requires a technical link to the advisory or fix")
        if self.validation == SymbolValidation.REJECTED and not self.rejection_reason:
            raise ValueError("REJECTED requires rejection_reason")
        return self


_CODE_EVIDENCE = {"IMPORT", "CALL", "PARENT_IMPORT", "CHILD_IMPORT_IN_PARENT", "CALL_IN_PARENT"}


class ReachabilityFinding(Strict):
    vuln_id: str
    purl: str
    dependency_type: DependencyType
    status: ReachabilityStatus
    level: AnalysisLevel
    candidates: list[SymbolCandidate] = Field(default_factory=list)
    selected_candidate_id: Optional[str] = None
    package_wide_advisory: bool = False  # advisory concerns the whole package, not a symbol
    dependency_paths: list[list[str]] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    analyzed_scope: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    confidence: Literal["LOW", "MEDIUM", "HIGH"]
    confidence_justification: str = Field(min_length=10)
    llm_assisted: bool = False

    @property
    def symbol(self) -> Optional[SymbolCandidate]:
        return next((c for c in self.candidates if c.candidate_id == self.selected_candidate_id), None)

    @model_validator(mode="after")
    def _rules(self):
        ids = [c.candidate_id for c in self.candidates]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate candidate_id")
        if self.selected_candidate_id is not None and self.symbol is None:
            raise ValueError("selected_candidate_id does not exist among candidates")
        validated = self.symbol is not None and self.symbol.validation == SymbolValidation.VALIDATED
        fn = self.level == AnalysisLevel.FUNCTION_LEVEL
        kinds = {e.kind for e in self.evidence}
        has_import_basis = bool(kinds & {"IMPORT", "PARENT_IMPORT"})
        transitive = self.dependency_type == DependencyType.TRANSITIVE
        s = self.status

        if s == ReachabilityStatus.REACHABLE:
            if not self.evidence:
                raise ValueError("REACHABLE requires evidence")
            if self.dependency_type == DependencyType.UNKNOWN:
                raise ValueError("REACHABLE requires a known dependency_type")
            if not has_import_basis:
                raise ValueError("REACHABLE requires an IMPORT or PARENT_IMPORT evidence")
            if transitive and not self.dependency_paths:
                raise ValueError("a transitive REACHABLE needs the dependency path")
            if fn:
                if not validated:
                    raise ValueError("FUNCTION_LEVEL REACHABLE requires a VALIDATED symbol")
                if not (kinds & {"CALL", "CALL_IN_PARENT"}):
                    raise ValueError("FUNCTION_LEVEL REACHABLE requires CALL or CALL_IN_PARENT evidence")
            elif not self.package_wide_advisory:
                raise ValueError(
                    "PACKAGE_LEVEL REACHABLE is only allowed for package-wide advisories"
                )
        if s == ReachabilityStatus.POTENTIALLY_USED:
            if fn:
                raise ValueError("POTENTIALLY_USED is a PACKAGE_LEVEL state")
            if not has_import_basis:
                raise ValueError("POTENTIALLY_USED requires an import evidence")
            if transitive and not self.dependency_paths:
                raise ValueError("a transitive POTENTIALLY_USED needs the dependency path")
        if s == ReachabilityStatus.NOT_DEMONSTRATED:
            if not self.analyzed_scope:
                raise ValueError("NOT_DEMONSTRATED requires analyzed_scope")
            if fn and not validated:
                raise ValueError("FUNCTION_LEVEL NOT_DEMONSTRATED requires a VALIDATED symbol")
        if s in (ReachabilityStatus.NOT_DEMONSTRATED, ReachabilityStatus.UNKNOWN) and not self.limitations:
            raise ValueError(f"{s.value} requires stated limitations")
        return self


def to_vex_state(status: ReachabilityStatus) -> str:
    """CycloneDX VEX analysis state. NOT_DEMONSTRATED is never 'not_affected'."""
    return "exploitable" if status == ReachabilityStatus.REACHABLE else "in_triage"


class A3Candidate(Strict):
    """LLM output: a proposal. It is a hypothesis until code validates it."""
    candidate_id: str = Field(pattern=r"^c[0-9]{1,2}$")
    symbol: str = Field(min_length=1, max_length=200)
    origin: Literal["ADVISORY_TEXT", "FIX_DIFF"]
    origin_quote: str = Field(min_length=3, max_length=200)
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
        ids = [c.candidate_id for c in self.candidates]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate candidate_id")
        return self


# =================================================================== AGENT 4
class RemediationOption(Strict):
    """An option BUILT AND CHECKED BY CODE. The LLM may only choose among these."""
    option_id: str = Field(pattern=r"^o[0-9]{1,3}$")
    strategy: Strategy
    target_version: Optional[str] = None
    update_type: UpdateType
    parent_constraint_ok: Optional[bool] = None  # None = unknown
    fixes_vulnerability: Optional[bool] = None  # from version_matcher; None = undetermined
    packages_impacted: int = Field(default=1, ge=0)
    notes: Optional[str] = None

    @model_validator(mode="after")
    def _rules(self):
        if self.strategy not in _NO_VERSION_STRATEGIES and not self.target_version:
            raise ValueError("this strategy requires target_version")
        return self


class PriorityInputs(Strict):
    """The facts the deterministic risk engine used. Makes a priority auditable."""
    cvss_max: Optional[float] = Field(default=None, ge=0, le=10)
    epss: Optional[float] = Field(default=None, ge=0, le=1)
    kev_listed: Optional[bool] = None
    reachability: ReachabilityStatus
    scope: Scope


_CMD_PREFIX = re.compile(
    r"^(pip install|python -m pip install|uv pip install|uv add|poetry add|"
    r"npm install|yarn add|pnpm add)( |$)"
)
_CMD_TOKEN = re.compile(
    r"^(--?[a-z][a-z\-]*|[@A-Za-z0-9_./\-]+((==|@)[A-Za-z0-9_.+!\-]+)?)$"
)


def is_safe_command(cmd: str) -> bool:
    """Strict allow-list. Anything else (pipes, redirects, chaining, quoting) is refused."""
    m = _CMD_PREFIX.match(cmd)
    if not m:
        return False
    rest = cmd[m.end():].split()
    return bool(rest) and all(_CMD_TOKEN.match(t) for t in rest)


class RemediationItem(Strict):
    vuln_id: str
    purl: str
    ecosystem: Ecosystem
    current_version: Optional[str] = None
    recommended_version: Optional[str] = None
    update_type: UpdateType
    strategy: Strategy
    option_id: Optional[str] = None
    proposed_commands: list[str] = Field(default_factory=list)
    executed: Literal[False] = False  # commands are NEVER executed by the system
    risk_priority: RiskPriority
    priority_rule: str = Field(min_length=1)  # id of the deterministic rule that fired
    priority_inputs: PriorityInputs
    difficulty: Difficulty
    difficulty_factors: list[str] = Field(default_factory=list)
    fix_verified: Optional[bool] = None  # recommended version checked as not affected
    constraints_verified: Optional[bool] = None  # project/parent constraints satisfied
    justification: str = Field(min_length=10)
    recommended_tests: list[str] = Field(default_factory=list)
    requires_human_validation: bool
    human_validation_reasons: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _rules(self):
        for cmd in self.proposed_commands:
            if not is_safe_command(cmd):
                raise ValueError(f"command refused by allow-list: {cmd!r}")
        if self.requires_human_validation != bool(self.human_validation_reasons):
            raise ValueError("requires_human_validation must match human_validation_reasons")
        if self.strategy == Strategy.NO_FIX_AVAILABLE:
            if self.recommended_version is not None or not self.requires_human_validation:
                raise ValueError("NO_FIX_AVAILABLE: no version and human validation required")
            return self
        if self.strategy == Strategy.MANUAL_REVIEW:
            if not self.requires_human_validation:
                raise ValueError("MANUAL_REVIEW requires human validation")
            return self
        if not self.recommended_version:
            raise ValueError("this strategy requires recommended_version")
        if self.fix_verified is False:
            raise ValueError("recommended version is still affected (fix_verified=False)")
        if self.constraints_verified is False:
            raise ValueError("recommended version violates constraints (incompatible)")
        if self.fix_verified is None and not self.requires_human_validation:
            raise ValueError("unverified fix requires human validation")
        if self.constraints_verified is None and not self.requires_human_validation:
            raise ValueError("unverified constraints require human validation")
        if self.update_type == UpdateType.MAJOR and not self.requires_human_validation:
            raise ValueError("a MAJOR update requires human validation")
        # update_type coherence: deterministic for PyPI only (PEP 440), nothing else yet.
        if self.ecosystem == Ecosystem.PYPI and self.current_version:
            from agenticsbom.services.version_matcher import classify_update

            expected = classify_update(self.current_version, self.recommended_version)
            if expected != UpdateType.UNKNOWN and self.update_type != expected:
                raise ValueError(
                    f"update_type {self.update_type.value} contradicts versions "
                    f"({self.current_version} -> {self.recommended_version} is {expected.value})"
                )
        elif self.ecosystem != Ecosystem.PYPI and self.update_type != UpdateType.UNKNOWN:
            raise ValueError("update_type cannot be verified for this ecosystem yet: use UNKNOWN")
        return self


class A4Choice(Strict):
    """LLM output: picks one option built by code, or none."""
    vuln_id: str
    chosen_option_id: Optional[str] = None
    justification: str = Field(min_length=10, max_length=600)
    rejected: dict[str, str] = Field(default_factory=dict)  # option_id -> reason
    requires_human_validation: bool


# =================================================================== AGENT 5
class ReportFact(Strict):
    fact_id: str = Field(pattern=r"^[a-z0-9_.\-]+$")
    label: str
    value_type: Literal["COUNT", "NUMBER", "PERCENT", "VERSION", "ADVISORY_ID", "STATUS", "TEXT"]
    value: Union[int, float, str]
    unit: Optional[str] = None
    source_ref: str  # table / computation that produced the value

    @model_validator(mode="after")
    def _types(self):
        numeric = self.value_type in ("COUNT", "NUMBER", "PERCENT")
        if numeric and not isinstance(self.value, (int, float)):
            raise ValueError(f"{self.value_type} fact needs a numeric value")
        if not numeric and not isinstance(self.value, str):
            raise ValueError(f"{self.value_type} fact needs a string value")
        if self.value_type == "COUNT" and (isinstance(self.value, float) or self.value < 0):
            raise ValueError("COUNT must be a non-negative integer")
        if self.value_type == "ADVISORY_ID" and not re.fullmatch(
            r"CVE-\d{4}-\d{4,}|GHSA(-[a-z0-9]{4}){3}", str(self.value)
        ):
            raise ValueError("ADVISORY_ID must be a CVE or GHSA identifier")
        return self


class FactSheet(Strict):
    facts: list[ReportFact]

    @model_validator(mode="after")
    def _unique(self):
        ids = [f.fact_id for f in self.facts]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate fact_id")
        return self

    def by_id(self) -> dict[str, ReportFact]:
        return {f.fact_id: f for f in self.facts}


class A5Section(Strict):
    section_id: str
    text_fr: str = Field(min_length=1)
    fact_ids_used: list[str] = Field(default_factory=list)
    generated_by: Literal["LLM", "TEMPLATE"] = "LLM"  # set by the orchestrator, not the LLM

    @model_validator(mode="after")
    def _facts_consistent(self):
        used = PLACEHOLDER_RE.findall(self.text_fr)
        if len(self.fact_ids_used) != len(set(self.fact_ids_used)):
            raise ValueError("duplicate fact_ids_used")
        if set(used) != set(self.fact_ids_used):
            raise ValueError("fact_ids_used must be exactly the placeholders used in text_fr")
        return self


# ------------------------------------------------- cross-checks vs the input
def check_a1_against_choices(choice_id: str, choices: list[A1Choice]) -> list[str]:
    by_id = {c.choice_id: c for c in choices}
    if choice_id not in by_id:
        return [f"choice_id not offered by code: {choice_id}"]
    best = min(c.priority_rank for c in choices)
    if by_id[choice_id].priority_rank != best:
        return ["chosen option does not have the best priority_rank set by code"]
    return []


def check_a2_against_input(out: A2Reconciliation, known_vuln_ids: set[str]) -> list[str]:
    return [
        f"unknown vuln_id in LLM output: {i.vuln_id}"
        for i in out.issues
        if i.vuln_id not in known_vuln_ids
    ]


def check_a3_quotes(out: A3SymbolProposals, untrusted_texts: list[str]) -> list[str]:
    """Quote must be verbatim in the supplied text and contain the symbol.
    This only filters absurd proposals; it is NOT a technical validation."""
    errors = []
    corpus = "\n".join(untrusted_texts)
    for c in out.candidates:
        if c.origin_quote not in corpus:
            errors.append(f"quote not found in input for symbol {c.symbol!r}")
        if c.symbol not in c.origin_quote:
            errors.append(f"symbol {c.symbol!r} not contained in its quote")
    return errors


def check_a4_against_options(out: A4Choice, options: list[RemediationOption]) -> list[str]:
    errors: list[str] = []
    by_id = {o.option_id: o for o in options}
    if out.chosen_option_id is not None:
        chosen = by_id.get(out.chosen_option_id)
        if chosen is None:
            errors.append(f"chosen option does not exist: {out.chosen_option_id}")
        else:
            if chosen.fixes_vulnerability is False:
                errors.append("chosen option does not fix the vulnerability")
            if chosen.parent_constraint_ok is False:
                errors.append("chosen option violates parent constraints")
    errors += [f"rejected id unknown: {k}" for k in out.rejected if k not in by_id]
    return errors
