import pytest
from pydantic import ValidationError

from agenticsbom.schemas import (
    A1Decision, A2Issue, A2Reconciliation, A3Candidate, A3SymbolProposals, A4Choice,
    A5Section, AnalysisLevel, Evidence, ReachabilityFinding, ReachabilityStatus,
    RemediationItem, SBOMQualityReport, SourceRecord, SymbolCandidate, Vulnerability,
    check_a2_against_input, check_a3_quotes, check_a4_against_candidates, check_a5_text,
)


def _vuln(**kw):
    base = dict(
        vuln_id="CVE-2020-14343", cve_id="CVE-2020-14343", purl="pkg:pypi/pyyaml@5.3",
        package="pyyaml", ecosystem="pypi", installed_version="5.3",
        source_records=[
            {"source": "OSV", "advisory_id": "GHSA-8q59-q68h-6hv4", "upstream_origin": "GHSA"},
            {"source": "GHSA", "advisory_id": "GHSA-8q59-q68h-6hv4", "upstream_origin": "GHSA"},
            {"source": "GRYPE", "advisory_id": "CVE-2020-14343"},
        ],
        verification_level="VERIFIED",
    )
    base.update(kw)
    return Vulnerability(**base)


def test_databases_are_not_independent_confirmations():
    v = _vuln()
    assert v.databases_returned == 3
    assert v.independent_origins_known == 1  # OSV and GHSA share one origin
    assert v.some_origin_unknown is True     # Grype origin unknown, stated as such


def test_invalid_cve_rejected():
    with pytest.raises(ValidationError):
        _vuln(cve_id="CVE-20-1")


def test_extra_field_rejected():
    with pytest.raises(ValidationError):
        _vuln(invented_score=9.9)


def _finding(**kw):
    base = dict(
        vuln_id="CVE-2020-14343", purl="pkg:pypi/pyyaml@5.3",
        status="UNKNOWN", level="PACKAGE_LEVEL", limitations=["no symbol available"],
        confidence="LOW", confidence_justification="Only package-level data.",
    )
    base.update(kw)
    return ReachabilityFinding(**base)


def test_reachable_requires_evidence():
    with pytest.raises(ValidationError):
        _finding(status="REACHABLE")


def test_function_level_reachable_requires_validated_symbol():
    ev = Evidence(kind="CALL", file="app.py", line=3, detail="yaml.load(...)")
    hypo = SymbolCandidate(symbol="yaml.load", origin="LLM_HYPOTHESIS")
    with pytest.raises(ValidationError):
        _finding(status="REACHABLE", level="FUNCTION_LEVEL", evidence=[ev], symbol=hypo)
    ok = SymbolCandidate(
        symbol="yaml.load", origin="ADVISORY_TEXT", origin_quote="yaml.load",
        validation="VALIDATED", validation_method="ast: symbol exists in pyyaml 5.3",
    )
    f = _finding(status="REACHABLE", level="FUNCTION_LEVEL", evidence=[ev], symbol=ok)
    assert f.status == ReachabilityStatus.REACHABLE
    assert f.level == AnalysisLevel.FUNCTION_LEVEL


def test_not_demonstrated_and_unknown_require_limitations():
    with pytest.raises(ValidationError):
        _finding(limitations=[])
    with pytest.raises(ValidationError):
        _finding(status="NOT_DEMONSTRATED", limitations=[])


def test_function_level_not_demonstrated_needs_validated_symbol():
    with pytest.raises(ValidationError):
        _finding(status="NOT_DEMONSTRATED", level="FUNCTION_LEVEL")


def test_potentially_used_is_package_level_only():
    with pytest.raises(ValidationError):
        _finding(status="POTENTIALLY_USED", level="FUNCTION_LEVEL")


def test_complete_sbom_impossible_with_unknown_versions():
    with pytest.raises(ValidationError):
        SBOMQualityReport(
            status="COMPLETE", justification="all good supposedly", lockfile_present=True,
            n_components=3, n_direct=1, n_transitive=2, n_exact_versions=2,
            n_unknown_versions=1,
        )


def test_remediation_commands_never_executed_and_rules():
    with pytest.raises(ValidationError):
        RemediationItem(
            vuln_id="x", purl="pkg:pypi/a@1", update_type="PATCH", strategy="UPGRADE_DIRECT",
            risk_priority="HIGH", priority_rule="R1", difficulty="LOW",
            justification="upgrade needed", requires_human_validation=False,
        )  # recommended_version missing
    with pytest.raises(ValidationError):
        RemediationItem(
            vuln_id="x", purl="pkg:pypi/a@1", recommended_version="2", update_type="PATCH",
            strategy="UPGRADE_DIRECT", risk_priority="HIGH", priority_rule="R1",
            difficulty="LOW", justification="upgrade needed",
            requires_human_validation=False, executed=True,
        )


def test_a1_controlled_resolution_needs_approval():
    with pytest.raises(ValidationError):
        A1Decision(
            action="RUN_CONTROLLED_RESOLUTION", ecosystem="npm",
            requires_user_approval=False, reason="no lockfile present in repo",
        )


def test_a2_unknown_vuln_id_is_flagged():
    out = A2Reconciliation(issues=[A2Issue(
        vuln_id="CVE-2099-0001", issue_type="RANGE_MISMATCH",
        description="Ranges differ between OSV and NVD.", sources_involved=["OSV", "NVD"],
        needs_verification=True,
    )])
    assert check_a2_against_input(out, {"CVE-2020-14343"})
    assert not check_a2_against_input(out, {"CVE-2099-0001"})


def test_a3_quote_must_be_verbatim_and_contain_symbol():
    advisory = "The function yaml.load() allows arbitrary code execution."
    good = A3SymbolProposals(give_up=False, candidates=[A3Candidate(
        symbol="yaml.load", origin="ADVISORY_TEXT",
        origin_quote="The function yaml.load() allows", rationale="named in advisory")])
    assert not check_a3_quotes(good, [advisory])
    bad = A3SymbolProposals(give_up=False, candidates=[A3Candidate(
        symbol="yaml.unsafe_load", origin="ADVISORY_TEXT",
        origin_quote="yaml.unsafe_load is vulnerable", rationale="invented")])
    assert check_a3_quotes(bad, [advisory])


def test_a3_give_up_rules():
    with pytest.raises(ValidationError):
        A3SymbolProposals(give_up=False, candidates=[])
    with pytest.raises(ValidationError):
        A3SymbolProposals(give_up=True)


def test_a4_chosen_candidate_must_exist():
    out = A4Choice(vuln_id="x", chosen_candidate_id="c9",
                   justification="Smallest safe change.", requires_human_validation=False)
    assert check_a4_against_candidates(out, {"c1", "c2"})


def test_a5_numbers_only_through_placeholders():
    facts, ids = {"n_vulns", "n_reachable"}, {"CVE-2020-14343"}
    ok = A5Section(section_id="exec", text_fr="Nous avons trouvé {{n_vulns}} failles dont "
                   "{{n_reachable}} atteignables, par exemple CVE-2020-14343.")
    assert not check_a5_text(ok, facts, ids)
    assert check_a5_text(A5Section(section_id="exec", text_fr="Nous avons trouvé 12 failles."),
                         facts, ids)
    assert check_a5_text(A5Section(section_id="exec", text_fr="Voir CVE-2099-9999."), facts, ids)
    assert check_a5_text(A5Section(section_id="exec", text_fr="Total {{n_invented}}."), facts, ids)
