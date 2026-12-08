"""Test builders. They return valid objects/kwargs that tests then break on purpose."""
from datetime import datetime, timezone

from agenticsbom.schemas import (
    ROOT, AffectedRange, AnalysisTarget, Component, Evidence, FixedVersion,
    PriorityInputs, SBOMQualityReport, SBOMResult, SymbolCandidate, SymbolChecks,
    VersionCheck, Vulnerability,
)

A = "pkg:pypi/a@1.0"
B = "pkg:pypi/b@2.0"
C = "pkg:pypi/c@3.0"
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)


def comp(purl, dep="DIRECT", parents=(), version="1.0", exact=True, depth=None, **kw):
    return Component(
        purl=purl, name=purl.split("/")[-1].split("@")[0], version=version,
        version_exact=exact, ecosystem=kw.pop("ecosystem", "pypi"), dependency_type=dep,
        scope="RUNTIME", parent_purls=list(parents), depth=depth, **kw,
    )


def default_components():
    return [comp(A, depth=1), comp(B, "TRANSITIVE", [A], version="2.0", depth=2)]


def quality(components, status="COMPLETE", **kw):
    count = lambda t: sum(c.dependency_type.value == t for c in components)  # noqa: E731
    base = dict(
        status=status, justification="computed by the test helper", lockfile_present=True,
        n_components=len(components), n_direct=count("DIRECT"), n_transitive=count("TRANSITIVE"),
        n_unknown_dependency_type=count("UNKNOWN"),
        n_exact_versions=sum(c.version_exact for c in components),
        n_unknown_versions=sum(c.version is None for c in components),
        n_uncertain_provenance=sum(c.uncertain_provenance for c in components),
    )
    if status == "COMPLETE":
        base["completeness_evidence"] = ["lockfile parsed, all versions resolved"]
    base.update(kw)
    return SBOMQualityReport(**base)


def make_sbom(components=None, edges=None, status="COMPLETE", qkw=None, target=None, **kw):
    components = default_components() if components is None else components
    edges = [(ROOT, A), (A, B)] if edges is None else edges
    target = target or AnalysisTarget(target_type="REPOSITORY", location="D:/projects/demo")
    return SBOMResult(
        target=target, components=components, edges=edges,
        quality=quality(components, status, **(qkw or {})), **kw,
    )


def pypi_range(*events, source="OSV", range_type="ECOSYSTEM"):
    return AffectedRange(
        range_type=range_type, source=source,
        events=[{"kind": k, "value": v} for k, v in events],
    )


def vuln_kwargs(**over):
    base = dict(
        vuln_id="CVE-2020-14343", cve_id="CVE-2020-14343", purl="pkg:pypi/pyyaml@5.3",
        package="pyyaml", ecosystem="pypi", installed_version="5.3",
        source_records=[
            {"source": "OSV", "advisory_id": "GHSA-8q59-q68h-6hv4", "upstream_origin": "GHSA"},
            {"source": "GHSA", "advisory_id": "GHSA-8q59-q68h-6hv4", "upstream_origin": "GHSA"},
            {"source": "GRYPE", "advisory_id": "CVE-2020-14343"},
        ],
        affected_ranges=[pypi_range(("introduced", "0"), ("fixed", "5.4"))],
        fixed_versions=[FixedVersion(version="5.4", source="OSV", range_type="ECOSYSTEM")],
        version_check=VersionCheck(status="AFFECTED", method="pep440 osv events"),
        verification_level="VERIFIED",
    )
    base.update(over)
    return base


def make_vuln(**over):
    return Vulnerability(**vuln_kwargs(**over))


def ev(kind, file="app.py", line=3, detail="evidence"):
    if kind == "DEPENDENCY_PATH":
        return Evidence(kind=kind, detail=detail)
    return Evidence(kind=kind, file=file, line=line, detail=detail)


def validated(cid="c1", symbol="yaml.load"):
    return SymbolCandidate(
        candidate_id=cid, symbol=symbol, origin="ADVISORY_TEXT", origin_quote="yaml.load() allows",
        validation="VALIDATED",
        checks=SymbolChecks(
            exists_in_installed_package=True, existence_method="ast: def found in yaml/__init__.py",
            linked_to_advisory=True, link_evidence="symbol is modified in the fix diff",
        ),
    )


def hypothesis(cid="c2", symbol="yaml.unsafe_load"):
    return SymbolCandidate(candidate_id=cid, symbol=symbol, origin="LLM_HYPOTHESIS")


def finding_kwargs(**over):
    base = dict(
        vuln_id="CVE-2020-14343", purl="pkg:pypi/pyyaml@5.3", dependency_type="DIRECT",
        status="UNKNOWN", level="PACKAGE_LEVEL", limitations=["no vulnerable symbol available"],
        confidence="LOW", confidence_justification="Only package-level data is available.",
    )
    base.update(over)
    return base


def item_kwargs(**over):
    base = dict(
        vuln_id="CVE-2020-14343", purl="pkg:pypi/pyyaml@5.3", ecosystem="pypi",
        current_version="5.3", recommended_version="5.4", update_type="MINOR",
        strategy="UPGRADE_DIRECT", proposed_commands=["pip install pyyaml==5.4"],
        risk_priority="HIGH", priority_rule="R-REACHABLE-HIGH",
        priority_inputs=PriorityInputs(cvss_max=9.8, reachability="REACHABLE", scope="RUNTIME"),
        difficulty="LOW", fix_verified=True, constraints_verified=True,
        justification="A minor update removes the vulnerable range.",
        requires_human_validation=False,
    )
    base.update(over)
    return base
