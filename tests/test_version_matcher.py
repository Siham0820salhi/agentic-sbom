"""PEP 440 only. SemVer / Git / Debian ranges must come back UNDETERMINED, never guessed."""
import pytest

from agenticsbom.schemas import AffectedRange, Ecosystem, UpdateType, VersionCheckStatus
from agenticsbom.services.version_matcher import (
    classify_update, compare, fixes_vulnerability, is_affected, satisfies_specifier,
)
from helpers import make_vuln, pypi_range

AFFECTED = VersionCheckStatus.AFFECTED
NOT_AFFECTED = VersionCheckStatus.NOT_AFFECTED
UNDETERMINED = VersionCheckStatus.UNDETERMINED
PYPI = Ecosystem.PYPI


def status(version, ranges, eco=PYPI):
    return is_affected(version, ranges, eco).status


class TestCompare:
    def test_versions_are_not_compared_as_strings(self):
        assert "10.0" < "9.0"  # the string trap
        assert compare("10.0", "9.0") == 1

    def test_prerelease_is_lower_than_final(self):
        assert compare("1.0.0rc1", "1.0.0") == -1

    def test_invalid_version_returns_none(self):
        assert compare("not-a-version", "1.0") is None


class TestClassifyUpdate:
    @pytest.mark.parametrize("current,target,expected", [
        ("1.2.3", "1.2.4", UpdateType.PATCH),
        ("1.2.3", "1.3.0", UpdateType.MINOR),
        ("1.9.9", "2.0.0", UpdateType.MAJOR),
        ("5.3", "5.4", UpdateType.MINOR),
        ("1.0", "1!0.5", UpdateType.MAJOR),  # epoch change
        ("2.0", "1.9", UpdateType.UNKNOWN),  # downgrade
        ("1.0", "1.0", UpdateType.UNKNOWN),  # no change
        ("abc", "1.0", UpdateType.UNKNOWN),
    ])
    def test_classification(self, current, target, expected):
        assert classify_update(current, target) == expected


class TestOsvEvents:
    MULTI = [pypi_range(("introduced", "0"), ("fixed", "1.2"), ("introduced", "2.0"), ("fixed", "2.3"))]

    @pytest.mark.parametrize("version,expected", [
        ("1.1", AFFECTED), ("1.2", NOT_AFFECTED), ("1.5", NOT_AFFECTED),
        ("2.0", AFFECTED), ("2.2.9", AFFECTED), ("2.3", NOT_AFFECTED),
        ("10.0", NOT_AFFECTED),  # a string comparison would wrongly place 10.0 below 2.3
    ])
    def test_several_events_in_one_range(self, version, expected):
        assert status(version, self.MULTI) == expected

    def test_last_affected_is_inclusive(self):
        r = [pypi_range(("introduced", "1.0"), ("last_affected", "1.5"))]
        assert status("1.5", r) == AFFECTED
        assert status("1.5.1", r) == NOT_AFFECTED
        assert status("0.9", r) == NOT_AFFECTED

    def test_unsorted_events_are_handled(self):
        r = [pypi_range(("fixed", "1.2"), ("introduced", "0"))]
        assert status("1.1", r) == AFFECTED

    def test_any_matching_range_makes_the_version_affected(self):
        r = [pypi_range(("introduced", "0"), ("fixed", "1.0")),
             pypi_range(("introduced", "3.0"), ("fixed", "3.2"))]
        assert status("3.1", r) == AFFECTED


class TestUndetermined:
    def test_git_and_semver_ranges_are_not_evaluated(self):
        git = AffectedRange(range_type="GIT", repo="https://github.com/o/r", source="OSV",
                            events=[{"kind": "introduced", "value": "abc123"}])
        assert status("1.0", [git]) == UNDETERMINED
        assert status("1.0", [pypi_range(("introduced", "0"), range_type="SEMVER")]) == UNDETERMINED

    def test_a_proven_affected_range_wins_over_an_unevaluated_one(self):
        git = AffectedRange(range_type="GIT", repo="https://github.com/o/r", source="OSV",
                            events=[{"kind": "introduced", "value": "abc123"}])
        eco = pypi_range(("introduced", "0"), ("fixed", "2.0"))
        assert status("1.0", [git, eco]) == AFFECTED

    def test_not_affected_is_never_claimed_when_a_range_could_not_be_evaluated(self):
        git = AffectedRange(range_type="GIT", repo="https://github.com/o/r", source="OSV",
                            events=[{"kind": "introduced", "value": "abc123"}])
        eco = pypi_range(("introduced", "0"), ("fixed", "1.0"))
        assert status("5.0", [eco, git]) == UNDETERMINED

    def test_other_ecosystems_are_not_supported_yet(self):
        r = [pypi_range(("introduced", "0"), ("fixed", "1.0"))]
        assert status("0.5", r, Ecosystem.NPM) == UNDETERMINED

    def test_invalid_installed_version(self):
        assert status("banana", [pypi_range(("introduced", "0"))]) == UNDETERMINED

    def test_no_ranges(self):
        assert status("1.0", []) == UNDETERMINED

    def test_non_pep440_event_value(self):
        assert status("1.0", [pypi_range(("introduced", "0"), ("fixed", "v-next"))]) == UNDETERMINED


class TestFixesVulnerability:
    RANGES = [pypi_range(("introduced", "0"), ("fixed", "5.4"))]

    def test_fixed_version_is_outside_the_range(self):
        assert fixes_vulnerability("5.4", self.RANGES, PYPI) is True

    def test_version_still_inside_the_range(self):
        assert fixes_vulnerability("5.3.1", self.RANGES, PYPI) is False

    def test_undetermined_gives_none_not_a_guess(self):
        assert fixes_vulnerability("5.4", self.RANGES, Ecosystem.NPM) is None


class TestSpecifier:
    def test_constraints(self):
        assert satisfies_specifier("5.4", ">=5.4,<6") is True
        assert satisfies_specifier("6.0", ">=5.4,<6") is False

    def test_unparseable_inputs_give_none(self):
        assert satisfies_specifier("5.4", "this is not a specifier") is None
        assert satisfies_specifier("nope", ">=1") is None


class TestIntegrationWithSchemas:
    def test_a_matcher_result_can_justify_a_verified_vulnerability(self):
        v = make_vuln()
        res = is_affected(v.installed_version, v.affected_ranges, v.ecosystem)
        assert res.status == AFFECTED and v.verification_level.value == "VERIFIED"
