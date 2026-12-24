"""Remediation and risk priority (tasks E5-01 to E5-04)."""
import pytest

from agenticsbom.schemas import (
    ReachabilityFinding, ReachabilityStatus, RiskPriority, Strategy, UpdateType,
)
from agenticsbom.services import remediation
from helpers import finding_kwargs, make_vuln, pypi_range


def vuln(installed="5.3.1", fixed=("5.4",), cvss=None, **over):
    scores = cvss if cvss is not None else [{
        "score": 9.8, "version": "3.1",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "source": "OSV"}]
    base = dict(
        installed_version=installed,
        purl=f"pkg:pypi/pyyaml@{installed}",
        affected_ranges=[pypi_range(("introduced", "0"), ("fixed", "5.4"))],
        fixed_versions=[{"version": v, "source": "OSV", "range_type": "ECOSYSTEM"}
                        for v in fixed],
        cvss=scores,
    )
    base.update(over)
    return make_vuln(**base)


def finding(status="POTENTIALLY_USED", **over):
    kwargs = dict(status=status, purl="pkg:pypi/pyyaml@5.3.1")
    if status == "NOT_DEMONSTRATED":
        kwargs["analyzed_scope"] = ["."]
    if status == "POTENTIALLY_USED":
        kwargs["evidence"] = [{"kind": "IMPORT", "file": "app.py", "line": 1,
                               "detail": "imported"}]
    kwargs.update(over)
    return ReachabilityFinding(**finding_kwargs(**kwargs))


# ================================================================== the rules
class TestPriority:
    @pytest.mark.parametrize("score, status, expected, rule", [
        (9.8, ReachabilityStatus.POTENTIALLY_USED, RiskPriority.CRITICAL, "R1-USED-CRITICAL"),
        (7.5, ReachabilityStatus.POTENTIALLY_USED, RiskPriority.HIGH, "R2-USED-HIGH"),
        (4.0, ReachabilityStatus.POTENTIALLY_USED, RiskPriority.MEDIUM, "R3-USED"),
        (9.8, ReachabilityStatus.UNKNOWN, RiskPriority.HIGH, "R4-UNKNOWN-CRITICAL"),
        (5.0, ReachabilityStatus.UNKNOWN, RiskPriority.MEDIUM, "R5-UNKNOWN"),
        (9.8, ReachabilityStatus.NOT_DEMONSTRATED, RiskPriority.MEDIUM,
         "R6-NOT-DEMONSTRATED-CRITICAL"),
        (5.0, ReachabilityStatus.NOT_DEMONSTRATED, RiskPriority.LOW, "R7-NOT-DEMONSTRATED"),
    ])
    def test_each_rule(self, score, status, expected, rule):
        assert remediation.priority(score, status) == (expected, rule)

    def test_no_score_is_unknown_not_low(self):
        """The absence of a score is not good news."""
        assert remediation.priority(None, ReachabilityStatus.POTENTIALLY_USED)[0] \
            is RiskPriority.UNKNOWN

    def test_not_demonstrated_never_falls_to_the_bottom_with_a_critical_score(self):
        """No path demonstrated is not the same as no risk."""
        assert remediation.priority(9.8, ReachabilityStatus.NOT_DEMONSTRATED)[0] \
            is RiskPriority.MEDIUM

    def test_using_the_package_raises_the_priority(self):
        """The whole point of the research question, as one assertion."""
        used = remediation.priority(9.8, ReachabilityStatus.POTENTIALLY_USED)[0]
        not_used = remediation.priority(9.8, ReachabilityStatus.NOT_DEMONSTRATED)[0]
        assert used is RiskPriority.CRITICAL and not_used is RiskPriority.MEDIUM


# ================================================================== the options
class TestOptions:
    def test_the_lowest_confirmed_fixed_version_is_chosen(self):
        option = remediation.build_options(vuln(fixed=("5.4", "6.0")))[0]
        assert option.target_version == "5.4" and option.strategy is Strategy.UPGRADE_DIRECT

    def test_a_version_that_does_not_fix_is_not_proposed(self):
        """3.0 is inside the affected range: proposing it would be a false fix."""
        option = remediation.build_options(vuln(fixed=("3.0",)))[0]
        assert option.strategy is Strategy.NO_FIX_AVAILABLE

    def test_no_fixed_version_at_all(self):
        option = remediation.build_options(vuln(fixed=()))[0]
        assert option.strategy is Strategy.NO_FIX_AVAILABLE and option.target_version is None

    def test_the_update_type_is_computed_from_the_versions(self):
        assert remediation.build_options(vuln())[0].update_type is UpdateType.MINOR


# ===================================================================== the plan
class TestPlan:
    def test_an_item_is_auditable(self):
        item = remediation.plan(vuln(), finding())
        assert item.priority_rule == "R1-USED-CRITICAL"
        assert item.priority_inputs.cvss_max == 9.8
        assert item.priority_inputs.reachability is ReachabilityStatus.POTENTIALLY_USED

    def test_the_command_is_proposed_never_executed(self):
        item = remediation.plan(vuln(), finding())
        assert item.proposed_commands == ["pip install pyyaml==5.4"]
        assert item.executed is False

    def test_a_command_outside_the_allow_list_cannot_exist(self):
        """The contract refuses it, so no shell can ever be built from an item."""
        from agenticsbom.schemas import is_safe_command
        assert is_safe_command("pip install pyyaml==5.4")
        assert not is_safe_command("pip install pyyaml && rm -rf /")

    def test_the_unresolved_constraints_are_stated(self):
        item = remediation.plan(vuln(), finding())
        assert item.constraints_verified is None
        assert any("constraints" in reason for reason in item.human_validation_reasons)

    def test_no_fix_available_asks_for_a_human(self):
        item = remediation.plan(vuln(fixed=()), finding())
        assert item.strategy is Strategy.NO_FIX_AVAILABLE
        assert item.requires_human_validation and item.recommended_version is None

    def test_a_missing_finding_is_unknown_not_absence_of_risk(self):
        item = remediation.plan(vuln(), None)
        assert item.priority_inputs.reachability is ReachabilityStatus.UNKNOWN
        assert item.risk_priority is RiskPriority.HIGH

    def test_unknown_reachability_requires_usage_verification(self):
        item = remediation.plan(vuln(), finding(status="UNKNOWN"))

        assert item.priority_inputs.reachability is ReachabilityStatus.UNKNOWN
        assert item.risk_priority is RiskPriority.HIGH
        assert item.recommended_version == "5.4"
        assert item.proposed_commands == ["pip install pyyaml==5.4"]
        assert item.executed is False
        assert item.requires_human_validation is True
        assert any(
            "usage" in reason.lower()
            for reason in item.human_validation_reasons
        )

    def test_a_major_update_requires_a_human(self):
        item = remediation.plan(
            vuln(installed="1.0", fixed=("2.0",),
                 affected_ranges=[pypi_range(("introduced", "0"), ("fixed", "2.0"))],
                 purl="pkg:pypi/pyyaml@1.0"),
            finding(purl="pkg:pypi/pyyaml@1.0"))
        assert item.update_type is UpdateType.MAJOR and item.requires_human_validation


# =================================================================== quick wins
class TestQuickWins:
    def test_one_update_fixing_several_advisories_comes_first(self):
        items = [
            remediation.plan(vuln(), finding()),
            remediation.plan(vuln(vuln_id="CVE-2021-0001", cve_id="CVE-2021-0001"),
                             finding()),
        ]
        wins = remediation.quick_wins(items)
        assert wins[0] == ("pkg:pypi/pyyaml", "5.4", 2)

    def test_an_item_without_a_version_is_not_a_quick_win(self):
        assert remediation.quick_wins([remediation.plan(vuln(fixed=()), finding())]) == []
