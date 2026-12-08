"""Deterministic version logic. PEP 440 ONLY (PyPI), using the `packaging` library.

Versions are never compared as strings. SemVer (npm), Debian and Git ranges are NOT
implemented: they return UNDETERMINED, never a guess.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from agenticsbom.schemas import (
    AffectedRange,
    Ecosystem,
    UpdateType,
    VersionCheckStatus,
    VersionEvent,
)


@dataclass(frozen=True)
class AffectedResult:
    status: VersionCheckStatus
    detail: str


def parse_version(value: str) -> Optional[Version]:
    try:
        return Version(value)
    except (InvalidVersion, TypeError):
        return None


def compare(a: str, b: str) -> Optional[int]:
    """-1, 0, 1, or None when a version is not valid PEP 440."""
    va, vb = parse_version(a), parse_version(b)
    if va is None or vb is None:
        return None
    return (va > vb) - (va < vb)


def classify_update(current: str, target: str) -> UpdateType:
    """Formal PEP 440 classification. UNKNOWN when unparseable, equal or a downgrade."""
    c, t = parse_version(current), parse_version(target)
    if c is None or t is None or t <= c:
        return UpdateType.UNKNOWN
    if t.epoch != c.epoch:
        return UpdateType.MAJOR
    cr = (tuple(c.release) + (0, 0, 0))[:3]
    tr = (tuple(t.release) + (0, 0, 0))[:3]
    if tr[0] != cr[0]:
        return UpdateType.MAJOR
    if tr[1] != cr[1]:
        return UpdateType.MINOR
    return UpdateType.PATCH


_RANK = {"introduced": 0, "fixed": 1, "last_affected": 1}


def _eval_ecosystem_range(v: Version, events: list[VersionEvent]) -> Optional[bool]:
    """OSV event algorithm. None when an event value is not a valid PEP 440 version."""
    parsed: list[tuple[Version, int, str]] = []
    for e in events:
        if e.kind == "limit":
            continue
        pv = parse_version(e.value)
        if pv is None:
            return None
        parsed.append((pv, _RANK[e.kind], e.kind))
    parsed.sort(key=lambda x: (x[0], x[1]))
    affected = False
    for pv, _, kind in parsed:
        if kind == "introduced" and v >= pv:
            affected = True
        elif kind == "fixed" and v >= pv:
            affected = False
        elif kind == "last_affected" and v > pv:
            affected = False
    return affected


def is_affected(version: str, ranges: list[AffectedRange], ecosystem: Ecosystem) -> AffectedResult:
    if ecosystem != Ecosystem.PYPI:
        return AffectedResult(
            VersionCheckStatus.UNDETERMINED,
            f"ecosystem {ecosystem.value} not supported yet (PEP 440 only)",
        )
    v = parse_version(version)
    if v is None:
        return AffectedResult(VersionCheckStatus.UNDETERMINED, f"invalid PEP 440 version: {version!r}")
    if not ranges:
        return AffectedResult(VersionCheckStatus.UNDETERMINED, "no ranges available")
    reasons: list[str] = []
    for r in ranges:
        if r.range_type != "ECOSYSTEM":
            reasons.append(f"{r.range_type} range not evaluated")
            continue
        result = _eval_ecosystem_range(v, r.events)
        if result is None:
            reasons.append("range contains a non PEP 440 version")
        elif result:
            return AffectedResult(VersionCheckStatus.AFFECTED, "inside an affected ECOSYSTEM range")
    if reasons:
        return AffectedResult(VersionCheckStatus.UNDETERMINED, "; ".join(reasons))
    return AffectedResult(VersionCheckStatus.NOT_AFFECTED, "outside all ECOSYSTEM ranges")


def fixes_vulnerability(target: str, ranges: list[AffectedRange], ecosystem: Ecosystem) -> Optional[bool]:
    """True: target is outside all ranges. False: still affected. None: cannot tell."""
    status = is_affected(target, ranges, ecosystem).status
    if status == VersionCheckStatus.NOT_AFFECTED:
        return True
    if status == VersionCheckStatus.AFFECTED:
        return False
    return None


def satisfies_specifier(version: str, specifier: str) -> Optional[bool]:
    """Does `version` satisfy a PEP 440 specifier such as '>=1.0,<6'? None if unparseable."""
    v = parse_version(version)
    if v is None:
        return None
    try:
        return SpecifierSet(specifier).contains(v, prereleases=True)
    except InvalidSpecifier:
        return None
