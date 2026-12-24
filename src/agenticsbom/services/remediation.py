"""Remediation options and risk priority, both decided by rules.

**The priority is ordinal and auditable.** Each item carries the identifier of the rule
that fired and the facts it used, so a reader can disagree with the rule rather than
with an opaque number. There is no global security score anywhere.

The rules, in order, first match wins:

| Rule | Condition | Priority |
|---|---|---|
| `R1-USED-CRITICAL` | package used, CVSS >= 9 | CRITICAL |
| `R2-USED-HIGH` | package used, CVSS >= 7 | HIGH |
| `R3-USED` | package used, any other score | MEDIUM |
| `R4-UNKNOWN-CRITICAL` | reachability unknown, CVSS >= 9 | HIGH |
| `R5-UNKNOWN` | reachability unknown | MEDIUM |
| `R6-NOT-DEMONSTRATED-CRITICAL` | nothing demonstrated, CVSS >= 9 | MEDIUM |
| `R7-NOT-DEMONSTRATED` | nothing demonstrated | LOW |
| `R8-NO-SCORE` | no CVSS score at all | UNKNOWN |

Two deliberate choices. `NOT_DEMONSTRATED` never falls to zero weight: no path was
demonstrated, which is not the same as no risk. And an item with no score is
`UNKNOWN`, never `LOW`: the absence of a score is not good news.

Commands are **proposed**, never executed, and every one of them must pass the
allow-list of the contract.
"""
from __future__ import annotations

from typing import Optional, Sequence

from agenticsbom.schemas import (
    Difficulty,
    Ecosystem,
    PriorityInputs,
    ReachabilityFinding,
    ReachabilityStatus,
    RemediationItem,
    RemediationOption,
    RiskPriority,
    Scope,
    Strategy,
    UpdateType,
    Vulnerability,
)
from agenticsbom.services import cvss as cvss_service
from agenticsbom.services.version_matcher import classify_update, fixes_vulnerability

USED_STATES = (ReachabilityStatus.REACHABLE, ReachabilityStatus.POTENTIALLY_USED)


def best_fixed_version(vuln: Vulnerability) -> Optional[str]:
    """The lowest fixed version that actually leaves every affected range.

    Lowest on purpose: the smallest jump that fixes the problem is the least risky.
    A version the matcher cannot confirm is not proposed.
    """
    from agenticsbom.services.version_matcher import parse_version

    candidates = []
    for fixed in vuln.fixed_versions:
        parsed = parse_version(fixed.version)
        if parsed is None:
            continue
        if fixes_vulnerability(fixed.version, vuln.affected_ranges, vuln.ecosystem) is True:
            candidates.append((parsed, fixed.version))
    return min(candidates)[1] if candidates else None


def build_options(vuln: Vulnerability) -> list[RemediationOption]:
    """Options built by code. Nothing here is a suggestion from a model."""
    target = best_fixed_version(vuln)
    if target is None:
        return [RemediationOption(option_id="o1", strategy=Strategy.NO_FIX_AVAILABLE,
                                  update_type=UpdateType.UNKNOWN,
                                  notes="no fixed version that the matcher can confirm")]
    update = (classify_update(vuln.installed_version, target)
              if vuln.installed_version else UpdateType.UNKNOWN)
    return [RemediationOption(
        option_id="o1",
        strategy=Strategy.UPGRADE_DIRECT,
        target_version=target,
        update_type=update,
        fixes_vulnerability=True,
        parent_constraint_ok=None,   # not verified: no resolver is run
        notes="lowest fixed version leaving every affected range",
    )]


def priority(
    cvss_max: Optional[float],
    status: ReachabilityStatus,
) -> tuple[RiskPriority, str]:
    """`(priority, rule_id)`. First match wins; the rule is recorded with the item."""
    if cvss_max is None:
        return RiskPriority.UNKNOWN, "R8-NO-SCORE"
    if status in USED_STATES:
        if cvss_max >= 9.0:
            return RiskPriority.CRITICAL, "R1-USED-CRITICAL"
        if cvss_max >= 7.0:
            return RiskPriority.HIGH, "R2-USED-HIGH"
        return RiskPriority.MEDIUM, "R3-USED"
    if status is ReachabilityStatus.UNKNOWN:
        if cvss_max >= 9.0:
            return RiskPriority.HIGH, "R4-UNKNOWN-CRITICAL"
        return RiskPriority.MEDIUM, "R5-UNKNOWN"
    if cvss_max >= 9.0:
        return RiskPriority.MEDIUM, "R6-NOT-DEMONSTRATED-CRITICAL"
    return RiskPriority.LOW, "R7-NOT-DEMONSTRATED"


def plan(vuln: Vulnerability, finding: Optional[ReachabilityFinding]) -> RemediationItem:
    """One vulnerability and its finding in, one auditable remediation item out."""
    status = finding.status if finding else ReachabilityStatus.UNKNOWN
    scope = Scope.RUNTIME
    cvss_max = cvss_service.worst(vuln.cvss)
    risk, rule = priority(cvss_max, status)
    inputs = PriorityInputs(
        cvss_max=cvss_max,
        epss=vuln.epss.score if vuln.epss else None,
        kev_listed=vuln.kev.listed if vuln.kev else None,
        reachability=status,
        scope=scope,
    )
    option = build_options(vuln)[0]
    reasons: list[str] = []

    if status is ReachabilityStatus.UNKNOWN:
        reasons.append(
            "package usage must be verified before applying the proposed remediation"
        )

    if option.strategy is Strategy.NO_FIX_AVAILABLE:
        reasons.append("no fixed version is available: the fix must be decided by a human")
        return RemediationItem(
            vuln_id=vuln.vuln_id, purl=vuln.purl, ecosystem=vuln.ecosystem,
            current_version=vuln.installed_version, recommended_version=None,
            update_type=UpdateType.UNKNOWN, strategy=Strategy.NO_FIX_AVAILABLE,
            option_id=option.option_id, risk_priority=risk, priority_rule=rule,
            priority_inputs=inputs, difficulty=Difficulty.UNKNOWN,
            justification=("No published fixed version could be confirmed for this "
                           "vulnerability."),
            requires_human_validation=True, human_validation_reasons=reasons,
        )

    if option.update_type is UpdateType.MAJOR:
        reasons.append("major version change: a breaking API change is possible")
    reasons.append("the project constraints were not resolved: no resolver is run")

    commands = [f"pip install {vuln.package}=={option.target_version}"]
    difficulty = {UpdateType.PATCH: Difficulty.LOW, UpdateType.MINOR: Difficulty.LOW,
                  UpdateType.MAJOR: Difficulty.HIGH}.get(option.update_type,
                                                         Difficulty.UNKNOWN)

    return RemediationItem(
        vuln_id=vuln.vuln_id, purl=vuln.purl, ecosystem=vuln.ecosystem,
        current_version=vuln.installed_version,
        recommended_version=option.target_version,
        update_type=option.update_type, strategy=option.strategy,
        option_id=option.option_id, proposed_commands=commands,
        risk_priority=risk, priority_rule=rule, priority_inputs=inputs,
        difficulty=difficulty,
        difficulty_factors=[f"update type: {option.update_type.value}"],
        fix_verified=True, constraints_verified=None,
        justification=(f"Version {option.target_version} leaves every affected range "
                       f"declared for {vuln.package}."),
        recommended_tests=["run the project test suite after the update"],
        requires_human_validation=True, human_validation_reasons=reasons,
    )


def quick_wins(items: Sequence[RemediationItem]) -> list[tuple[str, str, int]]:
    """`(purl, version, number of distinct advisories fixed)`, most first."""
    counts: dict[tuple[str, str], set[str]] = {}
    for item in items:
        if not item.recommended_version:
            continue
        key = (item.purl.split("@")[0], item.recommended_version)
        counts.setdefault(key, set()).add(item.vuln_id)
    return sorted(((purl, version, len(ids)) for (purl, version), ids in counts.items()),
                  key=lambda row: (-row[2], row[0]))


__all__ = ["USED_STATES", "best_fixed_version", "build_options", "priority", "plan",
           "quick_wins"]
