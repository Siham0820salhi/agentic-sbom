"""Connecteur NVD (tâche E3-04)."""
import httpx
import pytest

from agenticsbom.config import Settings
from agenticsbom.schemas import CPEStatus, CVSSScore
from agenticsbom.tools.http import HttpClient
from agenticsbom.tools.nvd import (
    DELAY_WITH_KEY, DELAY_WITHOUT_KEY, NvdClient, merge_scores,
)

PAYLOAD = {
    "vulnerabilities": [{
        "cve": {
            "id": "CVE-2020-14343",
            "metrics": {
                "cvssMetricV31": [{
                    "source": "nvd@nist.gov",
                    "cvssData": {"version": "3.1", "baseScore": 9.8,
                                 "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                }],
                "cvssMetricV2": [{
                    "source": "nvd@nist.gov",
                    "cvssData": {"version": "2.0", "baseScore": 7.5,
                                 "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P"},
                }],
            },
            "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:pyyaml:pyyaml:*:*:*:*:*:*:*:*",
                 "versionEndExcluding": "5.4"},
                {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux:*:*:*:*:*:*:*:*"},
            ]}]}],
        }
    }]
}


class Recorder:
    def __init__(self):
        self.delays = []

    def __call__(self, seconds):
        self.delays.append(seconds)


def client(handler=None, api_key=None):
    handler = handler or (lambda request: httpx.Response(200, json=PAYLOAD))
    http = HttpClient(settings=Settings.from_env({}),
                      transport=httpx.MockTransport(handler), sleep=lambda s: None)
    return NvdClient(http, api_key=api_key, sleep=Recorder())


class TestRequest:
    def test_the_query_is_by_cve_identifier(self):
        calls = []

        def handler(request):
            calls.append(request)
            return httpx.Response(200, json=PAYLOAD)

        client(handler).fetch("CVE-2020-14343")
        assert "cveId=CVE-2020-14343" in str(calls[0].url)

    def test_the_key_is_sent_as_a_header_when_present(self):
        calls = []

        def handler(request):
            calls.append(request)
            return httpx.Response(200, json=PAYLOAD)

        client(handler, api_key="nvd-secret-key").fetch("CVE-2020-14343")
        assert calls[0].headers.get("apikey") == "nvd-secret-key"

    def test_no_key_means_no_header(self):
        calls = []

        def handler(request):
            calls.append(request)
            return httpx.Response(200, json=PAYLOAD)

        client(handler).fetch("CVE-2020-14343")
        assert "apikey" not in calls[0].headers

    def test_the_delay_depends_on_the_key(self):
        """Sans clé : 5 requêtes / 30 s. L'attente est donc beaucoup plus longue."""
        assert client().delay == DELAY_WITHOUT_KEY
        assert client(api_key="k").delay == DELAY_WITH_KEY


class TestParsing:
    def test_the_official_cvss_is_extracted(self):
        enrichment = client().parse(PAYLOAD, "CVE-2020-14343")
        v31 = [s for s in enrichment.cvss if s.version == "3.1"]
        assert v31 and v31[0].score == 9.8 and v31[0].source.startswith("NVD/")

    def test_several_cvss_versions_coexist(self):
        """Les notes d'origine sont conservées, jamais écrasées."""
        versions = {s.version for s in client().parse(PAYLOAD, "CVE-2020-14343").cvss}
        assert versions == {"3.1", "2.0"}

    def test_a_vector_contradicting_its_version_is_dropped(self):
        payload = {"vulnerabilities": [{"cve": {"id": "CVE-1", "metrics": {
            "cvssMetricV31": [{"source": "x", "cvssData": {
                "version": "3.1", "baseScore": 5.0,
                "vectorString": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}}]}}}]}
        assert client().parse(payload, "CVE-1").cvss == []

    def test_vulnerable_cpe_matches_need_verification(self):
        matches = client().parse(PAYLOAD, "CVE-2020-14343").cpe_matches
        vulnerable = [m for m in matches if m.status is CPEStatus.NEEDS_VERIFICATION]
        assert vulnerable and "pyyaml" in vulnerable[0].cpe

    def test_a_non_vulnerable_cpe_is_rejected_not_dropped(self):
        matches = client().parse(PAYLOAD, "CVE-2020-14343").cpe_matches
        assert any(m.status is CPEStatus.REJECTED for m in matches)

    def test_the_version_bounds_are_kept_as_evidence(self):
        matches = client().parse(PAYLOAD, "CVE-2020-14343").cpe_matches
        assert "versionEndExcluding=5.4" in matches[0].evidence

    def test_an_unknown_identifier_is_reported_not_invented(self):
        enrichment = client().parse({"vulnerabilities": []}, "CVE-9999-1")
        assert not enrichment.ok and "ne connaît pas" in enrichment.error


class TestEnrich:
    def test_the_cap_limits_the_number_of_calls(self):
        """Sans plafond, cent avis demanderaient dix minutes d'attente."""
        nvd = client()
        results, notes = nvd.enrich([f"CVE-2020-{1000 + i}" for i in range(50)],
                                    max_cves=3)
        assert len(results) == 3 and nvd.calls == 3
        assert any("plafond" in note for note in notes)

    def test_the_rate_limit_is_respected_between_calls(self):
        nvd = client()
        nvd.enrich(["CVE-1", "CVE-2", "CVE-3"], max_cves=3)
        assert nvd.sleep.delays == [DELAY_WITHOUT_KEY, DELAY_WITHOUT_KEY]

    def test_the_absence_of_a_key_is_stated(self):
        _, notes = client().enrich(["CVE-1"], max_cves=1)
        assert any("sans clé" in note for note in notes)

    def test_a_failure_does_not_stop_the_others(self):
        """404 et non 503 : un 503 serait réessayé par le client HTTP, à juste titre."""
        def handler(request):
            if "CVE-A" in str(request.url):
                return httpx.Response(404)
            return httpx.Response(200, json=PAYLOAD)

        results, notes = client(handler).enrich(["CVE-A", "CVE-B"], max_cves=2)
        assert results[0].ok is False and results[1].ok is True
        assert any("non enrichis" in note for note in notes)

    def test_nothing_to_enrich_makes_no_call(self):
        nvd = client()
        results, _ = nvd.enrich([], max_cves=5)
        assert results == [] and nvd.calls == 0


class TestMerge:
    def osv_score(self):
        return CVSSScore(score=9.8, version="3.1", source="OSV",
                         vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    def test_the_osv_score_is_never_overwritten(self):
        nvd_scores = client().parse(PAYLOAD, "CVE-2020-14343").cvss
        merged = merge_scores([self.osv_score()], nvd_scores)
        sources = {score.source for score in merged}
        assert "OSV" in sources and any(s.startswith("NVD/") for s in sources)

    def test_the_same_vector_from_the_same_source_is_not_duplicated(self):
        score = self.osv_score()
        assert len(merge_scores([score], [score])) == 1

    def test_merging_nothing_changes_nothing(self):
        assert merge_scores([self.osv_score()], []) == [self.osv_score()]
