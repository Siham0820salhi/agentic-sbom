"""OSV connector and CVSS scoring tests (tasks E3-01, E3-02).

The OSV record used here is the shape of a real one: identifiers, aliases, severity as
vectors with no number, an ECOSYSTEM range with events.
"""
import httpx
import pytest

from agenticsbom.config import Settings
from agenticsbom.schemas import Ecosystem, VerificationLevel
from agenticsbom.services import cvss
from agenticsbom.tools.http import HttpClient
from agenticsbom.tools.osv import OsvClient, normalise_ecosystem, purl_without_version

RECORD = {
    "id": "GHSA-8q59-q68h-6hv4",
    "aliases": ["CVE-2020-14343", "PYSEC-2021-142"],
    "summary": "Improper input validation in PyYAML",
    "details": "The function yaml.full_load() allows code execution.",
    "severity": [
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H"},
    ],
    "affected": [{
        "package": {"name": "pyyaml", "ecosystem": "PyPI", "purl": "pkg:pypi/pyyaml"},
        "ranges": [{"type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "5.4"}]}],
    }],
    "references": [{"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/CVE-2020-14343"}],
}
INSTALLED = {"pyyaml": "5.3.1"}


def osv(handler=None):
    handler = handler or (lambda request: httpx.Response(200, json={}))
    http = HttpClient(settings=Settings.from_env({}),
                      transport=httpx.MockTransport(handler), sleep=lambda s: None)
    return OsvClient(http)


# ======================================================================= CVSS
class TestCvss:
    @pytest.mark.parametrize("vector, expected", [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),   # network denial of service
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ])
    def test_published_reference_values(self, vector, expected):
        """Checked against the scores published for these vectors."""
        assert cvss.from_vector(vector)[0] == expected

    def test_the_version_comes_from_the_vector(self):
        assert cvss.from_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")[1] == "3.0"

    def test_cvss_v4_is_not_guessed(self):
        """Its formula is a lookup table; an approximation would be an invented score."""
        assert cvss.from_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H") is None

    @pytest.mark.parametrize("bad", ["", "nonsense", "CVSS:2.0/AV:N", "CVSS:3.1/AV:X/AC:L"])
    def test_malformed_vectors_give_no_score(self, bad):
        assert cvss.from_vector(bad) is None

    def test_no_score_is_unrated_not_low(self):
        assert cvss.severity_label(None) == "UNRATED"

    @pytest.mark.parametrize("score, label", [
        (9.8, "CRITICAL"), (7.0, "HIGH"), (4.0, "MEDIUM"), (0.1, "LOW"), (0.0, "NONE")])
    def test_bands(self, score, label):
        assert cvss.severity_label(score) == label


# ================================================================== normalising
class TestNormalising:
    def test_pypi_case_is_normalised(self):
        assert normalise_ecosystem("PyPI") is Ecosystem.PYPI

    def test_an_unknown_ecosystem_is_other_not_a_guess(self):
        assert normalise_ecosystem("Hex") is Ecosystem.OTHER

    def test_an_advisory_purl_has_no_version(self):
        assert purl_without_version("pkg:pypi/pyyaml@5.3") == "pkg:pypi/pyyaml"


# ====================================================================== parsing
class TestParsing:
    def vuln(self, record=None, installed=None):
        parsed = osv().parse(record or RECORD, installed or INSTALLED)
        return parsed[0] if parsed else None

    def test_one_vulnerability_per_installed_package(self):
        assert len(osv().parse(RECORD, INSTALLED)) == 1

    def test_identifiers_are_split_by_kind(self):
        vuln = self.vuln()
        assert vuln.vuln_id == "GHSA-8q59-q68h-6hv4"
        assert vuln.cve_id == "CVE-2020-14343"
        assert vuln.ghsa_id == "GHSA-8q59-q68h-6hv4"
        assert "PYSEC-2021-142" in vuln.aliases

    def test_the_purl_carries_the_installed_version(self):
        assert self.vuln().purl == "pkg:pypi/pyyaml@5.3.1"

    def test_the_range_is_read(self):
        ranges = self.vuln().affected_ranges
        assert len(ranges) == 1 and [e.kind for e in ranges[0].events] == ["introduced", "fixed"]

    def test_the_fixed_version_is_extracted(self):
        assert [f.version for f in self.vuln().fixed_versions] == ["5.4"]

    def test_the_installed_version_is_checked_against_the_range(self):
        vuln = self.vuln()
        assert vuln.version_check.status.value == "AFFECTED"
        assert vuln.verification_level is VerificationLevel.VERIFIED

    def test_a_fixed_version_is_not_reported_as_affected(self):
        vuln = self.vuln(installed={"pyyaml": "5.4"})
        assert vuln.version_check.status.value == "NOT_AFFECTED"
        assert vuln.verification_level is VerificationLevel.NEEDS_VERIFICATION

    def test_the_v3_score_is_computed_and_the_v4_vector_is_dropped(self):
        scores = self.vuln().cvss
        assert len(scores) == 1 and scores[0].score == 9.8 and scores[0].version == "3.1"

    def test_a_withdrawn_advisory_is_not_a_vulnerability(self):
        record = dict(RECORD, withdrawn="2026-01-01T00:00:00Z")
        assert osv().parse(record, INSTALLED) == []

    def test_a_package_we_do_not_have_is_skipped(self):
        assert osv().parse(RECORD, {"requests": "2.31.0"}) == []

    def test_an_unreadable_range_leaves_the_reason(self):
        record = dict(RECORD, affected=[{
            "package": {"name": "pyyaml", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "5.4"}]}],
        }])
        vuln = self.vuln(record)
        assert vuln.affected_ranges == [] and vuln.missing_info

    def test_the_source_record_keeps_its_provenance(self):
        record = self.vuln().source_records[0]
        assert record.source.value == "OSV" and record.upstream_origin == "GHSA"

    def test_multiple_installed_versions_are_checked_independently(self):
        parsed = osv().parse(
            RECORD,
            {"pyyaml": ["5.3.1", "5.4", "5.3.1"]},
        )

        assert len(parsed) == 2

        by_version = {v.installed_version: v for v in parsed}

        assert by_version["5.3.1"].version_check.status.value == "AFFECTED"
        assert by_version["5.4"].version_check.status.value == "NOT_AFFECTED"

        assert by_version["5.3.1"].purl == "pkg:pypi/pyyaml@5.3.1"
        assert by_version["5.4"].purl == "pkg:pypi/pyyaml@5.4"

    def test_duplicate_affected_entries_merge_their_ranges(self):
        second_affected = {
            "package": {
                "name": "pyyaml",
                "ecosystem": "PyPI",
            },
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [
                    {"introduced": "5.4"},
                    {"fixed": "6.0"},
                ],
            }],
        }

        record = dict(
            RECORD,
            affected=[RECORD["affected"][0], second_affected],
        )

        parsed = osv().parse(record, {"pyyaml": ["5.3.1", "5.5", "6.0"]})

        assert len(parsed) == 3
        by_version = {v.installed_version: v for v in parsed}

        assert by_version["5.3.1"].version_check.status.value == "AFFECTED"
        assert by_version["5.5"].version_check.status.value == "AFFECTED"
        assert by_version["6.0"].version_check.status.value == "NOT_AFFECTED"
        assert len(by_version["5.5"].affected_ranges) == 2

    def test_same_fixed_version_from_different_range_types_is_preserved(self):
        record = dict(RECORD, affected=[{
            "package": {
                "name": "pyyaml",
                "ecosystem": "PyPI",
            },
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "5.4"},
                    ],
                },
                {
                    "type": "SEMVER",
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "5.4"},
                    ],
                },
            ],
        }])

        vuln = self.vuln(record)

        fixed = {
            (item.version, item.range_type)
            for item in vuln.fixed_versions
        }

        assert fixed == {
            ("5.4", "ECOSYSTEM"),
            ("5.4", "SEMVER"),
        }

    def test_a_non_pypi_advisory_is_not_interpreted_as_pypi(self):
        record = dict(RECORD, affected=[{
            "package": {
                "name": "pyyaml",
                "ecosystem": "npm",
            },
            "ranges": [{
                "type": "SEMVER",
                "events": [
                    {"introduced": "0"},
                    {"fixed": "5.4"},
                ],
            }],
        }])

        assert osv().parse(record, INSTALLED) == []

    def test_an_advisory_without_ecosystem_is_not_guessed_as_pypi(self):
        record = dict(RECORD, affected=[{
            "package": {"name": "pyyaml"},
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [
                    {"introduced": "0"},
                    {"fixed": "5.4"},
                ],
            }],
        }])

        assert osv().parse(record, INSTALLED) == []
# ================================================================== querybatch
class TestQueryBatch:
    def test_identifiers_are_collected(self):
        def handler(request):
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": "GHSA-aaaa-bbbb-cccc"}, {"id": "PYSEC-2021-142"}]}]})

        ids, result = osv(handler).query_batch([{"name": "pyyaml", "version": "5.3.1"}])
        assert result.ok and ids == ["GHSA-aaaa-bbbb-cccc", "PYSEC-2021-142"]

    def test_duplicates_across_packages_are_merged(self):
        def handler(request):
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": "GHSA-x"}]}, {"vulns": [{"id": "GHSA-x"}]}]})

        ids, _ = osv(handler).query_batch([{"name": "a", "version": "1"},
                                           {"name": "b", "version": "2"}])
        assert ids == ["GHSA-x"]

    def test_pagination_is_followed(self):
        pages = [
            httpx.Response(200, json={"results": [{"vulns": [{"id": "A"}]}],
                                      "next_page_token": "tok"}),
            httpx.Response(200, json={"results": [{"vulns": [{"id": "B"}]}]}),
        ]
        calls = []

        def handler(request):
            calls.append(request)
            return pages[min(len(calls) - 1, 1)]

        ids, _ = osv(handler).query_batch([{"name": "a", "version": "1"}])
        assert ids == ["A", "B"] and len(calls) == 2

    def test_a_failure_returns_what_was_found_and_the_reason(self):
        ids, result = osv(lambda r: httpx.Response(503)).query_batch(
            [{"name": "a", "version": "1"}])
        assert ids == [] and result.ok is False

    def test_an_empty_project_makes_no_call(self):
        calls = []

        def handler(request):
            calls.append(request)
            return httpx.Response(200, json={"results": []})

        ids, _ = osv(handler).query_batch([])
        assert ids == [] and calls == []
