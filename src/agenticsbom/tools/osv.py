"""OSV.dev connector: the one source of the minimal pipeline.

Two steps, because that is how the API works:

1. `POST /v1/querybatch` asks about many packages in one request and answers with
   identifiers only (`{id, modified}`), plus a `next_page_token` when there are more.
2. `GET /v1/vulns/{id}` returns the full record of one advisory.

Parsing rules learnt from a real record (PyYAML / CVE-2020-14343):

- the severity is given as **CVSS vectors with no numeric score**, so the score is
  computed from the vector and the CVSS version is read from the **vector prefix**,
  never from the `type` field, which cannot tell 3.0 from 3.1 apart;
- `ecosystem` is `"PyPI"` while our enum uses `"pypi"`;
- the advisory PURL carries **no version**, the SBOM one does: the two are never mixed;
- a record may be **withdrawn**; such an advisory is not a vulnerability and is
  skipped, with the reason kept in the result.

Everything that cannot be determined stays unknown: no range we cannot read is turned
into "not affected".
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Optional, Sequence

from agenticsbom.runtime.contracts import SourceRawResult
from agenticsbom.schemas import (
    AdvisorySource,
    AffectedRange,
    CVSSScore,
    Ecosystem,
    FixedVersion,
    SourceAvailability,
    VerificationLevel,
    VersionCheck,
    Vulnerability,
)
from agenticsbom.services import cvss as cvss_service
from agenticsbom.services.version_matcher import is_affected
from agenticsbom.tools.http import HttpClient, HttpResult

OSV_BASE = "https://api.osv.dev"
BATCH_SIZE = 100
_EVENT_KINDS = ("introduced", "fixed", "last_affected", "limit")


def normalise_ecosystem(value: Optional[str]) -> Ecosystem:
    """`PyPI` -> `pypi`. Anything we do not model stays OTHER, never a guess."""
    text = (value or "").strip().lower()
    return {"pypi": Ecosystem.PYPI, "npm": Ecosystem.NPM,
            "debian": Ecosystem.DEB, "alpine": Ecosystem.APK}.get(text, Ecosystem.OTHER)


def purl_without_version(purl: str) -> str:
    return purl.split("@", 1)[0]


@dataclass
class OsvScanResult:
    """What one OSV pass produced, with the reasons behind what is missing."""
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    raw: Optional[SourceRawResult] = None
    availability: Optional[SourceAvailability] = None
    withdrawn: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


class OsvClient:
    """Reads OSV through the single HTTP door. Holds no state between scans."""

    source = AdvisorySource.OSV

    def __init__(self, http: HttpClient, *, base_url: str = OSV_BASE):
        self.http = http
        self.base_url = base_url.rstrip("/")

    # ------------------------------------------------------------------ step 1
    def query_batch(self, packages: Sequence[Mapping[str, str]]) -> tuple[list[str], HttpResult]:
        """Identifiers of the advisories touching those packages, deduplicated.

        `packages` is a list of {"name": ..., "version": ...}. Pagination is followed,
        because a large project can exceed one page.
        """
        found: list[str] = []
        seen: set[str] = set()
        last: HttpResult = HttpResult(outcome="OK", data={"results": []})

        for start in range(0, len(packages), BATCH_SIZE):
            chunk = packages[start:start + BATCH_SIZE]
            token: Optional[str] = None
            while True:
                queries = [
                    {"package": {"name": item["name"], "ecosystem": "PyPI"},
                     "version": item["version"]}
                    for item in chunk
                ]
                body: dict[str, Any] = {"queries": queries}
                if token:
                    body["page_token"] = token
                last = self.http.post_json(f"{self.base_url}/v1/querybatch", body)
                if not last.ok:
                    return found, last
                results = (last.data or {}).get("results") or []
                for entry in results:
                    for vuln in entry.get("vulns") or []:
                        identifier = vuln.get("id")
                        if identifier and identifier not in seen:
                            seen.add(identifier)
                            found.append(identifier)
                token = (last.data or {}).get("next_page_token")
                if not token:
                    break
        return found, last

    # ------------------------------------------------------------------ step 2
    def fetch(self, advisory_id: str) -> HttpResult:
        return self.http.get_json(f"{self.base_url}/v1/vulns/{advisory_id}")

    # ------------------------------------------------------------------ parsing

    def parse(
        self,
        record: Mapping[str, Any],
        installed: Mapping[str, str | Sequence[str]],
    ) -> list[Vulnerability]:
        """Create one vulnerability per affected installed package version.

        `installed` maps a lowercase package name to either one version
        (backward-compatible) or several versions (all_variants mode).
        Each version is checked independently against the OSV affected ranges.
        """
        if record.get("withdrawn"):
            return []

        advisory_id = record.get("id") or ""
        aliases = [a for a in (record.get("aliases") or []) if isinstance(a, str)]
        identifiers = [advisory_id, *aliases]
        cve_id = next((i for i in identifiers if i.startswith("CVE-")), None)
        ghsa_id = next((i for i in identifiers if i.startswith("GHSA-")), None)
        scores = self._scores(record)

        out: list[Vulnerability] = []

        # Regrouper toutes les plages d'un même package avant de vérifier
        # les versions installées. Un avis OSV peut contenir plusieurs
        # entrées affected pour le même package.
        package_ranges: dict[str, tuple[str, list[AffectedRange]]] = {}

        for affected in record.get("affected") or []:
            package = affected.get("package") or {}
            name = (package.get("name") or "").strip()
            key = name.lower()
            ecosystem = normalise_ecosystem(package.get("ecosystem"))

            # Ce parseur utilise les versions et PURL PyPI uniquement.
            # Ne jamais interpréter un autre écosystème comme PyPI.
            if ecosystem is not Ecosystem.PYPI:
                continue

            if not name or key not in installed:
                continue

            ranges = self._ranges(affected)

            if key not in package_ranges:
                package_ranges[key] = (name, [])

            package_ranges[key][1].extend(ranges)

        for key, (name, ranges) in package_ranges.items():
            raw_versions = installed[key]
            versions = (
                [raw_versions]
                if isinstance(raw_versions, str)
                else list(raw_versions)
            )

            versions = list(dict.fromkeys(
                version.strip()
                for version in versions
                if isinstance(version, str) and version.strip()
            ))

            fixed = self._fixed(ranges)

            for version in versions:
                purl = f"pkg:pypi/{key}@{version}"
                check = self._check(version, ranges)

                level = (
                    VerificationLevel.VERIFIED
                    if check.status.value == "AFFECTED"
                    else VerificationLevel.NEEDS_VERIFICATION
                )
                missing = (
                    []
                    if ranges
                    else ["OSV gave no readable affected range"]
                )

                out.append(Vulnerability(
                    vuln_id=advisory_id,
                    cve_id=cve_id,
                    ghsa_id=ghsa_id,
                    osv_id=advisory_id,
                    aliases=[a for a in aliases if a != advisory_id],
                    purl=purl,
                    package=name,
                    ecosystem=Ecosystem.PYPI,
                    installed_version=version,
                    source_records=[{
                        "source": AdvisorySource.OSV,
                        "advisory_id": advisory_id,
                        "aliases": aliases,
                        "upstream_origin": (
                            "GHSA" if advisory_id.startswith("GHSA-") else None
                        ),
                        "references": [
                            r.get("url", "")
                            for r in (record.get("references") or [])
                            if r.get("url")
                        ][:10],
                        "retrieved_at": datetime.now(timezone.utc),
                    }],
                    affected_ranges=ranges,
                    fixed_versions=fixed,
                    cvss=scores,
                    version_check=check,
                    verification_level=level,
                    missing_info=missing,
                ))

        return out

    # ------------------------------------------------------------------ details
    def _scores(self, record: Mapping[str, Any]) -> list[CVSSScore]:
        scores: list[CVSSScore] = []
        for entry in record.get("severity") or []:
            vector = entry.get("score")
            if not isinstance(vector, str):
                continue
            parsed = cvss_service.from_vector(vector)
            if parsed is None:
                continue  # unsupported version: no score invented
            value, version = parsed
            scores.append(CVSSScore(score=value, version=version, vector=vector,
                                    source="OSV",
                                    retrieved_at=datetime.now(timezone.utc)))
        return scores

    def _ranges(self, affected: Mapping[str, Any]) -> list[AffectedRange]:
        ranges: list[AffectedRange] = []
        for entry in affected.get("ranges") or []:
            kind = entry.get("type")
            if kind not in ("ECOSYSTEM", "SEMVER", "GIT"):
                continue
            events = []
            for event in entry.get("events") or []:
                for name in _EVENT_KINDS:
                    if name in event:
                        events.append({"kind": name, "value": str(event[name])})
                        break
            if not any(e["kind"] == "introduced" for e in events):
                continue  # a range without a start cannot be evaluated
            ranges.append(AffectedRange(range_type=kind, events=events,
                                        source=AdvisorySource.OSV,
                                        repo=entry.get("repo")))
        return ranges

    def _fixed(self, ranges: Iterable[AffectedRange]) -> list[FixedVersion]:
        seen: set[tuple[str, str, str]] = set()
        out: list[FixedVersion] = []
        for entry in ranges:
            for event in entry.events:
                if event.kind != "fixed":
                    continue
                key = (event.value, "OSV", entry.range_type)
                if key in seen:
                    continue
                seen.add(key)
                out.append(FixedVersion(version=event.value, source=AdvisorySource.OSV,
                                        range_type=entry.range_type))
        return out

    def _check(self, version: str, ranges: list[AffectedRange]) -> VersionCheck:
        result = is_affected(version, ranges, Ecosystem.PYPI)
        return VersionCheck(status=result.status, method="pep440 osv events",
                            detail=result.detail)


__all__ = ["OSV_BASE", "BATCH_SIZE", "OsvClient", "OsvScanResult",
           "normalise_ecosystem", "purl_without_version"]
