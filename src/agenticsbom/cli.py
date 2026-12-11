"""`agenticsbom scan`: the real pipeline, wired into the graph.

The nodes built here are the real ones. They use the tools (`lockfiles`, `osv`,
`python_imports`) and the pure services (`sbom_builder`, `reachability`,
`remediation`), and they run through the same LangGraph graph that the fake nodes
exercised, with the same routers and the same final-status rule.

What this scope covers and what it does not is stated in the result itself, under
`coverage`: one source (OSV), reachability at package level, no NVD, no GHSA, no Grype,
no EPSS, no KEV, no LLM. Those gaps make the run `COMPLETED_PARTIAL`, which is the
honest status, not a failure.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from agenticsbom.config import Settings, ensure_directories, load_settings
from agenticsbom.orchestration.errors import isolated_node, unknown_finding
from agenticsbom.orchestration.graph import build_scan_graph, runnable_config
from agenticsbom.orchestration.routing import Node
from agenticsbom.orchestration.state import new_state
from agenticsbom.runtime.contracts import (
    InventoryFile, RepoInventory, RunConfig, RunStatus, SourceRawResult,
)
from agenticsbom.schemas import (
    A2Reconciliation, A5Section, AnalysisTarget, FactSheet, ReachabilityStatus,
    ReportFact, SourceAvailability, VulnerabilityResult,
)
from agenticsbom.reporting import cyclonedx, html_report
from agenticsbom.security.paths import PathNotAllowed, check_shape, resolve_under_roots
from agenticsbom.services import cvss as cvss_service
from agenticsbom.services import reachability, remediation, sbom_builder
from agenticsbom.services.report_validator import fallback_section
from agenticsbom.tools import lockfiles, python_imports
from agenticsbom.tools.http import HttpClient
from agenticsbom.tools.osv import OsvClient

UNAVAILABLE_SECTION = ("Section non disponible : aucun gabarit déterministe n'existe "
                       "encore pour cette section.")


class Clock:
    def now(self) -> datetime:
        return datetime.now(timezone.utc)


class RealNodes:
    """The 19 nodes, for real. Holds between-node context a `Send` payload cannot carry."""

    def __init__(self, root: Path, settings: Settings, osv: OsvClient):
        self.root = root
        self.settings = settings
        self.osv = osv
        self.parsed: Optional[lockfiles.ParsedFile] = None
        self.scan: Optional[python_imports.ImportScan] = None
        self.sbom = None
        self.advisory_ids: list[str] = []
        self.notes: list[str] = []
        self.cyclonedx: Optional[dict] = None

    # ---------------------------------------------------------------- agent 1
    def a1_detect(self, state):
        files = lockfiles.detect_files(self.root)
        self.scan = python_imports.scan_imports(self.root)
        inventory = RepoInventory(
            target=state["target"],
            files=[InventoryFile(path=path.name, status="DETECTED", ecosystem="pypi")
                   for path, _ in files],
            n_files_scanned=self.scan.files_scanned + len(files),
            limitations=list(self.scan.unreadable),
        )
        return {"inventory": inventory, "run_status": RunStatus.RUNNING,
                "counters": {"python_files": self.scan.files_scanned,
                             "imports_found": len(self.scan.sites)}}

    def a1_choose(self, state):
        chosen = lockfiles.best_file(self.root)
        return {"a1_choice_id": chosen.name.replace(".", "_") if chosen else "none"}

    def a1_build(self, state):
        chosen = lockfiles.best_file(self.root)
        if chosen is None:
            self.parsed = lockfiles.ParsedFile(
                path=str(self.root), kind="none",
                limitations=["no dependency file found at the root of the project"])
        else:
            self.parsed = lockfiles.parse(chosen)
        self.sbom = sbom_builder.build(self.parsed, state["target"])
        return {"sbom": self.sbom}

    # ---------------------------------------------------------------- agent 2
    def a2_plan(self, state):
        return {}

    def a2_query_source(self, payload):
        packages = [{"name": component.name, "version": component.version}
                    for component in (self.sbom.components if self.sbom else [])
                    if component.version]
        ids, result = self.osv.query_batch(packages)
        self.advisory_ids = ids
        status = "OK" if result.ok else ("RATE_LIMITED" if result.outcome == "RATE_LIMITED"
                                         else "UNAVAILABLE")
        raw = SourceRawResult(
            source="OSV", status=status, queried_at=datetime.now(timezone.utc),
            n_records=len(ids), advisory_ids=ids, api_calls=result.attempts,
            error=None if result.ok else (result.error or "OSV did not answer"),
        )
        return {"source_results": {"OSV": raw},
                "availability": {"OSV": SourceAvailability(
                    source="OSV", status=status, detail=raw.error,
                    n_calls=result.attempts)},
                "counters": {"api_calls": result.attempts}}

    def a2_merge(self, state):
        return {}

    def a2_enrich(self, payload):
        """Not implemented in this scope: the source is marked SKIPPED, never faked."""
        source = payload["source"]
        return {
            "source_results": {source: SourceRawResult(
                source=source, status="SKIPPED",
                queried_at=datetime.now(timezone.utc))},
            "availability": {source: SourceAvailability(
                source=source, status="SKIPPED",
                detail="not implemented in this scope")},
        }

    def a2_consolidate(self, state):
        installed = {component.purl.split("/")[-1].split("@")[0]: component.version
                     for component in self.sbom.components if component.version}
        vulnerabilities, calls = [], 0
        for advisory_id in self.advisory_ids:
            result = self.osv.fetch(advisory_id)
            calls += result.attempts
            if not result.ok or not isinstance(result.data, dict):
                self.notes.append(f"{advisory_id}: detail not retrieved")
                continue
            vulnerabilities.extend(self.osv.parse(result.data, installed))
        vulnerabilities = [v for v in vulnerabilities
                           if v.version_check and v.version_check.status.value == "AFFECTED"]
        availability = list((state.get("availability") or {}).values())
        return {"vuln_result": VulnerabilityResult(
            vulnerabilities=vulnerabilities, availability=availability,
            sbom_quality=self.sbom.quality.status),
            "counters": {"api_calls": calls}}

    def a2_reconcile(self, state):
        notes = list(self.notes) + [
            "single source: OSV. NVD, GHSA and Grype are not queried in this scope.",
            "the number of databases that returned a vulnerability is not a number of "
            "independent confirmations.",
        ]
        return {"a2_issues": A2Reconciliation(issues=[], coverage_notes=notes)}

    # ---------------------------------------------------------------- agent 3
    def a3_analyze_vuln(self, payload):
        finding = reachability.analyse(
            payload["vulnerability"], self.sbom, self.scan,
            analysed_scope=[f"{self.scan.files_scanned} Python file(s) under the project root"])
        return {"findings": {payload["key"]: finding}}

    def a3_collect(self, state):
        return {}

    # ---------------------------------------------------------------- agent 4
    def a4_plan_vuln(self, payload):
        item = remediation.plan(payload["vulnerability"], payload.get("finding"))
        return {"remediation_items": {payload["key"]: item}}

    def a4_consolidate(self, state):
        return {}

    def human_review(self, state):
        return {}

    # ---------------------------------------------------------------- agent 5
    def a5_facts(self, state):
        sbom = state["sbom"]
        findings = state.get("findings") or {}
        counts = reachability.summarise(findings.values())
        used = counts["REACHABLE"] + counts["POTENTIALLY_USED"]
        facts = [
            ReportFact(fact_id="n_components", label="Composants", value_type="COUNT",
                       value=sbom.quality.n_components,
                       source_ref="a1_build.sbom.quality.n_components"),
            ReportFact(fact_id="n_vulns", label="Vulnérabilités", value_type="COUNT",
                       value=len(state.get("vuln_result").vulnerabilities),
                       source_ref="a2_consolidate.vuln_result"),
            ReportFact(fact_id="n_reachable", label="Composants utilisés",
                       value_type="COUNT", value=used,
                       source_ref="a3.findings.status"),
            ReportFact(fact_id="n_unknown", label="Atteignabilité inconnue",
                       value_type="COUNT", value=counts["UNKNOWN"],
                       source_ref="a3.findings.status"),
            ReportFact(fact_id="n_unknown_versions", label="Versions inconnues",
                       value_type="COUNT", value=sbom.quality.n_unknown_versions,
                       source_ref="a1_build.sbom.quality.n_unknown_versions"),
            ReportFact(fact_id="sbom_status", label="Qualité du SBOM",
                       value_type="STATUS", value=sbom.quality.status.value,
                       source_ref="a1_build.sbom.quality.status"),
        ]
        return {"fact_sheet": FactSheet(facts=facts)}

    def a5_narrate(self, state):
        from agenticsbom.orchestration.routing import REQUIRED_SECTIONS

        sheet = state["fact_sheet"]
        sections = {}
        for name in REQUIRED_SECTIONS:
            section = fallback_section(name, sheet)
            sections[name] = section or A5Section(
                section_id=name, text_fr=UNAVAILABLE_SECTION, generated_by="TEMPLATE")
        return {"sections": sections, "counters": {"a5_narrate_attempts": 1}}

    def a5_validate(self, state):
        return {}

    def a5_export(self, state):
        """Builds the CycloneDX document. Writing it to disk is the caller's job, so
        the node stays free of file side effects."""
        self.cyclonedx = cyclonedx.build(
            state["sbom"],
            getattr(state.get("vuln_result"), "vulnerabilities", []),
            state.get("findings") or {},
            timestamp=Clock().now(),
            project_name=self.root.name or "analysed-project",
        )
        return {"report_paths": {"cyclonedx": "in-memory"}}

    def finalize(self, state):
        from agenticsbom.orchestration.errors import finalize_update

        return finalize_update(state)

    def mapping(self) -> dict[str, Any]:
        clock = Clock()
        plain = {
            Node.A1_DETECT: self.a1_detect, Node.A1_CHOOSE: self.a1_choose,
            Node.A1_BUILD: self.a1_build, Node.A2_PLAN: self.a2_plan,
            Node.A2_MERGE: self.a2_merge, Node.A2_CONSOLIDATE: self.a2_consolidate,
            Node.A2_RECONCILE: self.a2_reconcile, Node.A3_COLLECT: self.a3_collect,
            Node.A4_CONSOLIDATE: self.a4_consolidate, Node.HUMAN_REVIEW: self.human_review,
            Node.A5_FACTS: self.a5_facts, Node.A5_NARRATE: self.a5_narrate,
            Node.A5_VALIDATE: self.a5_validate, Node.A5_EXPORT: self.a5_export,
            Node.FINALIZE: self.finalize,
        }
        # fan-out nodes are isolated: one failing task must not stop the others
        plain[Node.A2_QUERY_SOURCE] = isolated_node(
            self.a2_query_source, node=Node.A2_QUERY_SOURCE, clock=clock)
        plain[Node.A2_ENRICH] = isolated_node(
            self.a2_enrich, node=Node.A2_ENRICH, clock=clock)
        plain[Node.A3_ANALYZE_VULN] = isolated_node(
            self.a3_analyze_vuln, node=Node.A3_ANALYZE_VULN, clock=clock,
            fallback=unknown_finding)
        plain[Node.A4_PLAN_VULN] = isolated_node(
            self.a4_plan_vuln, node=Node.A4_PLAN_VULN, clock=clock)
        return plain


# --------------------------------------------------------------------- report
def build_report(scan_id: str, root: Path, state: dict) -> dict:
    """The JSON a run produces: data, and the numbers that answer the question."""
    sbom = state["sbom"]
    result = state.get("vuln_result")
    vulnerabilities = list(result.vulnerabilities) if result else []
    findings = state.get("findings") or {}
    items = state.get("remediation_items") or {}
    counts = reachability.summarise(findings.values())
    used = counts["REACHABLE"] + counts["POTENTIALLY_USED"]
    needs_attention = used + counts["UNKNOWN"]

    severities: dict[str, int] = {}
    for vulnerability in vulnerabilities:
        label = cvss_service.severity_label(cvss_service.worst(vulnerability.cvss))
        severities[label] = severities.get(label, 0) + 1

    priorities: dict[str, int] = {}
    for item in items.values():
        priorities[item.risk_priority.value] = priorities.get(item.risk_priority.value, 0) + 1

    return {
        "scan_id": scan_id,
        "target": str(root),
        "status": state["run_status"].value,
        "tool_version": "0.1.0",
        "coverage": {
            "sources_queried": ["OSV"],
            "sources_not_implemented": ["NVD", "GHSA", "GRYPE", "EPSS", "KEV"],
            "reachability_level": "PACKAGE_LEVEL",
            "llm_used": False,
            "notes": state["a2_issues"].coverage_notes if state.get("a2_issues") else [],
        },
        "sbom": {
            "quality": sbom.quality.model_dump(mode="json"),
            "components": [c.model_dump(mode="json") for c in sbom.components],
            "edges": [list(edge) for edge in sbom.edges],
        },
        "vulnerabilities": [v.model_dump(mode="json") for v in vulnerabilities],
        "findings": {key: f.model_dump(mode="json") for key, f in findings.items()},
        "remediation": {key: i.model_dump(mode="json") for key, i in items.items()},
        "metrics": {
            "components": sbom.quality.n_components,
            "direct": sbom.quality.n_direct,
            "transitive": sbom.quality.n_transitive,
            "alerts_by_presence": len(vulnerabilities),
            "alerts_after_reachability": needs_attention,
            "reachability": counts,
            "severity": severities,
            "priority": priorities,
            "quick_wins": [{"purl": purl, "version": version, "fixes": fixes}
                           for purl, version, fixes in remediation.quick_wins(items.values())],
        },
        "errors": [e.model_dump(mode="json") for e in (state.get("errors") or [])],
        "counters": state.get("counters") or {},
    }


# ------------------------------------------------------------------------ run
def run_scan(root: Path, settings: Settings, *, scan_id: str = "scan") -> dict:
    target = AnalysisTarget(target_type="REPOSITORY", location=str(root))
    config = RunConfig(enabled_sources=["OSV"], interactive=False)
    with HttpClient(settings=settings) as http:
        nodes = RealNodes(root, settings, OsvClient(http))
        graph = build_scan_graph(nodes.mapping())
        state = graph.invoke(new_state(scan_id, target, config),
                             runnable_config(scan_id, config))
    report = build_report(scan_id, root, state)
    report["cyclonedx"] = nodes.cyclonedx
    return report


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agenticsbom",
        description="Analyse a Python project: SBOM, vulnerabilities, reachability.")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan a project directory")
    scan.add_argument("--path", required=True, help="directory of the project to analyse")
    scan.add_argument("--output", help="where to write the JSON result")
    scan.add_argument("--scan-id", default="scan")
    scan.add_argument("--allow-any-path", action="store_true",
                      help="skip the allowed-roots check (local use only)")

    args = parser.parse_args(argv)
    settings = load_settings()

    try:
        root = (check_shape(args.path) if args.allow_any_path
                else resolve_under_roots(args.path, settings.allowed_scan_roots))
    except PathNotAllowed as exc:
        print(f"path refused: {exc}", file=sys.stderr)
        return 2
    if not root.is_dir():
        print(f"not a directory: {root}", file=sys.stderr)
        return 2

    report = run_scan(root, settings, scan_id=args.scan_id)

    ensure_directories(settings)
    destination = Path(args.output) if args.output else settings.scan_dir(args.scan_id) / "scan.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    document = report.pop("cyclonedx", None)
    destination.write_text(json.dumps(report, indent=2, ensure_ascii=False),
                           encoding="utf-8")
    sbom_path = destination.with_name("sbom.cdx.json")
    if document is not None:
        sbom_path.write_text(cyclonedx.dumps(document), encoding="utf-8")
    html_path = destination.with_name("rapport.html")
    html_path.write_text(html_report.render(report), encoding="utf-8")

    metrics = report["metrics"]
    print(f"status            : {report['status']}")
    print(f"components        : {metrics['components']} "
          f"({metrics['direct']} direct, {metrics['transitive']} transitive)")
    print(f"alerts by presence: {metrics['alerts_by_presence']}")
    print(f"after reachability: {metrics['alerts_after_reachability']}")
    print(f"reachability      : {metrics['reachability']}")
    print(f"priority          : {metrics['priority']}")
    print(f"written to        : {destination}")
    if document is not None:
        print(f"CycloneDX SBOM    : {sbom_path}")
    print(f"rapport HTML      : {html_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
