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
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from agenticsbom.config import Settings, ensure_directories, load_settings
from agenticsbom.orchestration.errors import isolated_node, unknown_finding
from agenticsbom.orchestration.graph import build_scan_graph, runnable_config
from agenticsbom.orchestration.routing import Node, REQUIRED_SECTIONS
from agenticsbom.orchestration.state import new_state
from agenticsbom.runtime.contracts import (
    InventoryFile, RepoInventory, RunConfig, RunStatus, SourceRawResult,
)
from agenticsbom.schemas import (
    A2Reconciliation,
    A5Section,
    AnalysisLevel,
    AnalysisTarget,
    DependencyType,
    Ecosystem,
    FactSheet,
    ReachabilityFinding,
    ReachabilityStatus,
    SBOMQuality,
    ReportFact,
    ScannerTool,
    SourceAvailability,
    SourceRecord,
    SourceStatus,
    TargetEnvironment,
    VerificationLevel,
    VersionCheck,
    VersionCheckStatus,
    Vulnerability,
    VulnerabilityResult,
)
from agenticsbom.reporting import cyclonedx, html_report, pdf_report
from agenticsbom.security.paths import PathNotAllowed, check_shape, resolve_under_roots
from agenticsbom.services import cvss as cvss_service
from agenticsbom.services import metrics as metrics_service
from agenticsbom.services import reachability, remediation, sbom_builder
from agenticsbom.services.report_validator import (
    check_a5_text,
    fallback_section,
)
from agenticsbom.tools import grype, lockfiles, python_imports, syft
from agenticsbom.tools.http import HttpClient
from agenticsbom.tools.nvd import DEFAULT_MAX_CVES, NvdClient, merge_scores
from agenticsbom.tools.osv import OsvClient

UNAVAILABLE_SECTION = ("Section non disponible : aucun gabarit déterministe n'existe "
                       "encore pour cette section.")


class Clock:
    def now(self) -> datetime:
        return datetime.now(timezone.utc)


def _grype_ecosystem(purl: str) -> Ecosystem:
    """Déduit l'écosystème depuis le type du PURL."""
    package_type = (
        purl.split(":", 1)[1].split("/", 1)[0].lower()
        if purl.startswith("pkg:")
        else ""
    )

    return {
        "pypi": Ecosystem.PYPI,
        "npm": Ecosystem.NPM,
        "deb": Ecosystem.DEB,
        "apk": Ecosystem.APK,
    }.get(package_type, Ecosystem.OTHER)


def _grype_identifiers(match: grype.GrypeMatch) -> list[str]:
    """Retourne les identifiants uniques fournis par Grype."""
    return list(dict.fromkeys(
        value.strip()
        for value in [match.vuln_id, *match.aliases]
        if value and value.strip()
    ))


def _integrate_grype_matches(
    vulnerabilities: list[Vulnerability],
    matches: list[grype.GrypeMatch],
) -> list[Vulnerability]:
    """Fusionne prudemment les détections Grype avec les avis existants."""

    result = list(vulnerabilities)

    for match in matches:
        identifiers = _grype_identifiers(match)

        if not identifiers:
            continue

        grype_record = SourceRecord(
            source=ScannerTool.GRYPE,
            advisory_id=match.vuln_id,
            aliases=[
                identifier
                for identifier in identifiers
                if identifier != match.vuln_id
            ],
            upstream_origin=None,
            retrieved_at=datetime.now(timezone.utc),
        )

        existing_index = next(
            (
                index
                for index, vulnerability in enumerate(result)
                if match.purl
                and vulnerability.purl == match.purl
                and bool(
                    set(identifiers)
                    & {
                        vulnerability.vuln_id,
                        vulnerability.cve_id,
                        vulnerability.ghsa_id,
                        vulnerability.osv_id,
                        *vulnerability.aliases,
                    }
                )
            ),
            None,
        )

        if existing_index is not None:
            existing = result[existing_index]

            source_records = list(existing.source_records)
            grype_record_identifiers = {
                grype_record.advisory_id,
                *grype_record.aliases,
            }

            already_recorded = any(
                record.source == grype_record.source
                and bool(
                    grype_record_identifiers
                    & {
                        record.advisory_id,
                        *record.aliases,
                    }
                )
                for record in source_records
            )

            if not already_recorded:
                source_records.append(grype_record)

            aliases = list(dict.fromkeys(
                existing.aliases + identifiers
            ))

            result[existing_index] = existing.model_copy(update={
                "aliases": aliases,
                "source_records": source_records,
            })
            continue

        if not match.purl or not match.version or not match.package:
            continue

        cve_id = next(
            (
                identifier for identifier in identifiers
                if re.fullmatch(r"CVE-\d{4}-\d{4,}", identifier)
            ),
            None,
        )

        ghsa_id = next(
            (
                identifier for identifier in identifiers
                if re.fullmatch(
                    r"GHSA(-[a-z0-9]{4}){3}",
                    identifier,
                )
            ),
            None,
        )

        vuln_id = cve_id or ghsa_id or match.vuln_id

        result.append(Vulnerability(
            vuln_id=vuln_id,
            cve_id=cve_id,
            ghsa_id=ghsa_id,
            aliases=list(dict.fromkeys(identifiers)),
            purl=match.purl,
            package=match.package,
            ecosystem=_grype_ecosystem(match.purl),
            installed_version=match.version,
            source_records=[grype_record],
            affected_ranges=[],
            fixed_versions=[],
            cvss=[],
            version_check=VersionCheck(
                status=VersionCheckStatus.UNDETERMINED,
                method="GRYPE",
                detail=(
                    "Détection Grype : la plage affectée "
                    "n'a pas été vérifiée indépendamment."
                ),
            ),
            verification_level=VerificationLevel.NEEDS_VERIFICATION,
            missing_info=[
                "Plage de versions affectées non vérifiée indépendamment.",
                "Score CVSS non vérifié indépendamment.",
                "Versions corrigées Grype non vérifiées indépendamment.",
            ],
        ))

    return result


class RealNodes:
    """The real graph nodes. Holds between-node context a `Send` payload cannot carry."""

    def __init__(
            self,
            root: Path,
            settings: Settings,
            osv: OsvClient,
            nvd: Optional[NvdClient] = None,
            nvd_max: int = DEFAULT_MAX_CVES,
            use_grype: bool = False,
    ):
        self.root = root
        self.settings = settings
        self.osv = osv
        self.nvd = nvd
        self.nvd_max = nvd_max
        self.parsed: Optional[lockfiles.ParsedFile] = None
        self.scan: Optional[python_imports.ImportScan] = None
        self.sbom = None
        self.advisory_ids: list[str] = []
        self.notes: list[str] = []
        self.cyclonedx: Optional[dict] = None
        self.nvd_results: dict = {}
        self.records: dict = {}
        self.syft_components = []
        self.use_grype = use_grype
        self.grype_result: Optional[grype.GrypeResult] = None
        self.grype_comparison_vulnerabilities: list[Vulnerability] = []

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
            target = state["target"]
            environment = target.environment
            python_version = (
                environment.python_version if environment is not None else None
            )
            self.parsed = lockfiles.parse(
                chosen,
                python_version=python_version,
                resolution_mode=target.resolution_mode,
            )

        self.sbom = sbom_builder.build(self.parsed, state["target"])
        return {"sbom": self.sbom}

    def a1_syft(self, state):
        """Collecte un inventaire Syft complémentaire sans remplacer le SBOM."""

        empty_result = {
            "queried": True,
            "available": False,
            "status": "UNAVAILABLE",
            "tool_version": None,
            "spec_version": None,
            "duration_s": 0.0,
            "error": None,
            "n_components": 0,
            "comparison": None,
            "components": [],
        }

        # Réinitialiser l'inventaire pour éviter toute donnée résiduelle.
        self.syft_components = []

        try:
            result = syft.scan(self.root)

            if not result.ok:
                empty_result.update({
                    "status": "FAILED" if result.available else "UNAVAILABLE",
                    "available": result.available,
                    "tool_version": result.tool_version,
                    "duration_s": result.duration_s,
                    "error": result.error or "Syft inventory unavailable",
                })
                return {
                    "syft_result": empty_result,
                    "analysis_packages": [],
                }

            self.syft_components = list(result.components)

            components = [
                {
                    "name": component.name,
                    "version": component.version,
                    "purl": component.purl,
                }
                for component in self.syft_components
            ]

            # Le SBOM principal peut être absent.
            primary_components = (
                self.sbom.components
                if self.sbom is not None
                else []
            )

            comparison = syft.compare(
                primary_components,
                self.syft_components,
            )

            # Seuls les composants identifiés avec une version
            # peuvent être transmis à A2 pour la recherche OSV.
            analysis_packages = [
                {
                    "name": component.name,
                    "version": component.version,
                    "purl": component.purl,
                    "origin": "SYFT",
                }
                for component in self.syft_components
                if component.name and component.version
            ]

            syft_result = {
                "queried": True,
                "available": True,
                "status": "OK",
                "tool_version": result.tool_version,
                "spec_version": result.spec_version,
                "duration_s": result.duration_s,
                "error": None,
                "n_components": len(components),
                "comparison": comparison,
                "components": components,
            }

            return {
                "syft_result": syft_result,
                "analysis_packages": analysis_packages,
            }

        except Exception as exc:
            self.syft_components = []

            empty_result.update({
                "status": "FAILED",
                "error": f"{type(exc).__name__}: {exc}",
            })

            return {
                "syft_result": empty_result,
                "analysis_packages": [],
            }

    # ---------------------------------------------------------------- agent 2
    def a2_plan(self, state):
        return {}

    def a2_query_source(self, payload):
        """Interroge **la** source que le routeur a confiee a cette tache.

        Le routeur cree une tache par source activee. Lire `payload["source"]` n'est
        donc pas un detail : sans cela, chaque tache interrogeait OSV, et activer une
        seconde source ne faisait qu'interroger OSV deux fois. Mesure a l'appui dans
        `tests/orchestration/test_source_fanout.py`.

        NVD n'est pas interrogee ici : elle s'interroge par identifiant CVE, donc apres
        que `a2_merge` a reecrit les alias. Elle est reportee, pas ignoree.
        """
        source = payload.get("source", "OSV")
        if source != "OSV":
            detail = ("interrogee a l'etape d'enrichissement, apres la reecriture des "
                      "alias CVE" if source == "NVD" else "non implementee")
            return {"source_results": {source: SourceRawResult(
                        source=source, status="SKIPPED",
                        queried_at=datetime.now(timezone.utc))},
                    "availability": {source: SourceAvailability(
                        source=source, status="SKIPPED", detail=detail)}}

        # Le routeur fournit l'inventaire fusionné :
        # SBOM principal + composants supplémentaires de Syft.
        # Le fallback conserve la compatibilité avec les anciens appels.
        if "packages" in payload:
            packages = [
                {
                    "name": package["name"],
                    "version": package["version"],
                }
                for package in payload["packages"]
                if package.get("name") and package.get("version")
            ]
        else:
            packages = [
                {
                    "name": component.name,
                    "version": component.version,
                }
                for component in (self.sbom.components if self.sbom else [])
                if component.name and component.version
            ]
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
        """Récupère le détail de chaque avis et **réécrit les alias CVE** dans
        `advisory_ids`.

        C'est le contrat annoncé par `routing.plan_enrichment` : NVD s'interroge par
        identifiant CVE, or OSV répond en GHSA ou PYSEC. Sans cette réécriture, l'étape
        d'enrichissement n'aurait rien à enrichir. C'est aussi la raison pour laquelle
        l'agent 2 compte deux étapes et non une.
        """
        calls = 0
        cve_ids: set[str] = set()
        for advisory_id in self.advisory_ids:
            result = self.osv.fetch(advisory_id)
            calls += result.attempts
            if not result.ok or not isinstance(result.data, dict):
                self.notes.append(f"{advisory_id} : détail non récupéré")
                continue
            self.records[advisory_id] = result.data
            for alias in result.data.get("aliases") or []:
                if isinstance(alias, str) and alias.startswith("CVE-"):
                    cve_ids.add(alias)

        existing = (state.get("source_results") or {}).get("OSV")
        if existing is None:
            return {"counters": {"api_calls": calls}}
        merged = sorted(set(existing.advisory_ids) | cve_ids)
        updated = existing.model_copy(update={
            "advisory_ids": merged,
            "n_records": max(existing.n_records, len(merged)),
            "api_calls": existing.api_calls + calls,
        })
        return {"source_results": {"OSV": updated}, "counters": {"api_calls": calls}}

    def a2_enrich(self, payload):
        """NVD quand elle est activée ; les autres enrichissements sont marqués
        SKIPPED plutôt que simulés."""
        source = payload["source"]
        if source != "NVD" or self.nvd is None:
            return {
                "source_results": {source: SourceRawResult(
                    source=source, status="SKIPPED",
                    queried_at=datetime.now(timezone.utc))},
                "availability": {source: SourceAvailability(
                    source=source, status="SKIPPED",
                    detail="non implémenté dans ce périmètre")},
            }

        cve_ids = list(payload.get("cve_ids") or [])
        results, notes = self.nvd.enrich(cve_ids, max_cves=self.nvd_max)
        self.nvd_results.update({r.cve_id: r for r in results if r.ok})
        self.notes.extend(notes)
        failed = [r for r in results if not r.ok]
        status = "OK" if not failed else ("UNAVAILABLE" if len(failed) == len(results)
                                          else "PARTIAL")
        raw = SourceRawResult(
            source="NVD", status=status, queried_at=datetime.now(timezone.utc),
            n_records=len(self.nvd_results),
            advisory_ids=sorted(self.nvd_results),
            api_calls=self.nvd.calls,
            error=None if status == "OK" else f"{len(failed)} avis non enrichis",
        )
        return {
            "source_results": {"NVD": raw},
            "availability": {"NVD": SourceAvailability(
                source="NVD", status=status, detail=raw.error,
                n_calls=self.nvd.calls)},
            "counters": {"api_calls": self.nvd.calls},
        }

    def a2_consolidate(self, state):
        """Consolide les vulnérabilités OSV sur l'inventaire SBOM + Syft."""

        installed_versions: dict[str, set[str]] = {}

        def add_package(name: str, version: str, purl: str = ""):
            if not name or not version:
                return

            # Conserver la même clé que OsvClient.parse().
            # Le PURL est prioritaire pour rester cohérent avec
            # la construction actuelle de l'inventaire principal.
            package_name = (
                purl.split("/")[-1].split("@")[0].lower()
                if purl
                else name.strip().lower()
            )

            if package_name:
                installed_versions.setdefault(
                    package_name, set()
                ).add(version.strip())

        # 1. Composants du SBOM principal.
        for component in (self.sbom.components if self.sbom else []):
            add_package(
                name=component.name,
                version=component.version,
                purl=component.purl,
            )

        # 2. Composants supplémentaires détectés par Syft.
        for component in (state.get("analysis_packages") or []):
            add_package(
                name=component.get("name", ""),
                version=component.get("version", ""),
                purl=component.get("purl", ""),
            )

        # 3. Fusion des versions sans doublons.
        installed = {
            package_name: sorted(versions)
            for package_name, versions in installed_versions.items()
        }

        # 4. Analyse des avis OSV.
        vulnerabilities = []
        for record in self.records.values():
            vulnerabilities.extend(self.osv.parse(record, installed))

        vulnerabilities = [
            vulnerability
            for vulnerability in vulnerabilities
            if (
                vulnerability.version_check
                and vulnerability.version_check.status.value == "AFFECTED"
            )
        ]

        # 5. Enrichissement NVD : comportement existant conservé.
        if self.nvd_results:
            enriched = []

            for vuln in vulnerabilities:
                extra = self.nvd_results.get(vuln.cve_id or "")

                if extra is None:
                    enriched.append(vuln)
                    continue

                enriched.append(vuln.model_copy(update={
                    "cvss": merge_scores(vuln.cvss, extra.cvss),
                    "cpe_matches": extra.cpe_matches,
                    "source_records": vuln.source_records + [SourceRecord(
                        source="NVD",
                        advisory_id=extra.cve_id,
                        upstream_origin="NVD",
                        retrieved_at=datetime.now(timezone.utc),
                    )],
                }))

            vulnerabilities = enriched
        # 6. Exécution de Grype pendant A2, sur le SBOM principal.
        self.grype_result = None

        if self.use_grype:
            if self.sbom is None:
                self.grype_result = grype.GrypeResult(
                    available=grype.available(),
                    matches=[],
                    tool_version=None,
                    duration_s=0.0,
                    error="Aucun SBOM principal disponible pour lancer Grype.",
                )
            else:
                try:
                    grype_sbom = cyclonedx.build(
                        self.sbom,
                        timestamp=Clock().now(),
                        project_name="agenticsbom-grype-scan",
                    )

                    with tempfile.TemporaryDirectory(
                        prefix="agenticsbom-grype-"
                    ) as dossier:
                        sbom_path = Path(dossier) / "sbom.cdx.json"
                        sbom_path.write_text(
                            cyclonedx.dumps(grype_sbom),
                            encoding="utf-8",
                        )

                        self.grype_result = grype.scan_sbom(sbom_path)

                except Exception as exc:
                    self.grype_result = grype.GrypeResult(
                        available=grype.available(),
                        matches=[],
                        tool_version=None,
                        duration_s=0.0,
                        error=(
                            "Échec de l'exécution Grype : "
                            f"{type(exc).__name__}"
                        ),
                    )

        # Conserver la référence OSV/NVD avant d'ajouter les détections Grype.
        # Elle servira à calculer une comparaison indépendante dans le rapport.
        self.grype_comparison_vulnerabilities = list(vulnerabilities)

        # Disponibilité des sources déjà interrogées.
        availability = list(
            (state.get("availability") or {}).values()
        )

        # Ajouter Grype aux vulnérabilités et à la couverture A2.
        if self.use_grype and self.grype_result is not None:
            if self.grype_result.ok:
                vulnerabilities = _integrate_grype_matches(
                    vulnerabilities,
                    self.grype_result.matches,
                )
                grype_status = SourceStatus.OK
                grype_detail = (
                    f"{len(self.grype_result.matches)} détection(s) "
                    "retournée(s) par Grype."
                )
            elif not self.grype_result.available:
                grype_status = SourceStatus.UNAVAILABLE
                grype_detail = self.grype_result.error or (
                    "Grype n'est pas disponible."
                )
            else:
                grype_status = SourceStatus.PARTIAL
                grype_detail = self.grype_result.error or (
                    "L'exécution de Grype n'a pas abouti."
                )

            # Éviter une disponibilité GRYPE en double.
            availability = [
                entry
                for entry in availability
                if entry.source != ScannerTool.GRYPE
            ]

            availability.append(SourceAvailability(
                source=ScannerTool.GRYPE,
                status=grype_status,
                detail=grype_detail,
            ))

        # Le SBOM principal peut être absent si l'inventaire
        # utilisé pour l'analyse provient uniquement de Syft.
        sbom_quality = (
            self.sbom.quality.status
            if self.sbom is not None
            else SBOMQuality.INSUFFICIENT_DATA
        )

        return {
            "vuln_result": VulnerabilityResult(
                vulnerabilities=vulnerabilities,
                availability=availability,
                sbom_quality=sbom_quality,
            )
        }

    def a2_reconcile(self, state):
        """Les notes de couverture décrivent ce qui a réellement été interrogé."""
        vuln_result = state.get("vuln_result")

        if vuln_result is not None:
            availability = {
                entry.source.value: entry
                for entry in vuln_result.availability
            }
        else:
            availability = state.get("availability") or {}

        queried = sorted(name for name, entry in availability.items()
                         if entry.status.value != "SKIPPED")
        skipped = sorted(name for name, entry in availability.items()
                         if entry.status.value == "SKIPPED")
        notes = list(self.notes)
        notes.append("Sources interrogées : " + (", ".join(queried) or "aucune") + ".")
        absent = [name for name in ("GHSA",) if name not in availability]
        if skipped or absent:
            notes.append("Sources non interrogées : "
                         + ", ".join(sorted(set(skipped) | set(absent))) + ".")
        notes.append("Le nombre de bases ayant retourné une vulnérabilité n'est pas un "
                     "nombre de confirmations indépendantes : OSV redistribue des avis "
                     "GitHub, et les bases se recouvrent.")
        return {"a2_issues": A2Reconciliation(issues=[], coverage_notes=notes)}

    # ---------------------------------------------------------------- agent 3
    def a3_analyze_vuln(self, payload):
        vulnerability = payload["vulnerability"]

        if payload.get("in_primary_sbom", True):
            # Comportement existant : analyse normale du SBOM principal.
            finding = reachability.analyse(
                vulnerability,
                self.sbom,
                self.scan,
                analysed_scope=[
                    f"{self.scan.files_scanned} Python file(s) under the project root"
                ],
            )
        else:
            # Composant Syft-only : pas de relation de dépendance vérifiable.
            finding = ReachabilityFinding(
                vuln_id=vulnerability.vuln_id,
                purl=vulnerability.purl,
                dependency_type=DependencyType.UNKNOWN,
                status=ReachabilityStatus.UNKNOWN,
                level=AnalysisLevel.PACKAGE_LEVEL,
                analyzed_scope=[
                    "Inventaire complémentaire Syft uniquement"
                ],
                limitations=[
                    "Composant détecté uniquement par Syft, absent du SBOM principal.",
                    "Aucune relation de dépendance vérifiable pour ce composant.",
                ],
                confidence="LOW",
                confidence_justification=(
                    "No dependency relationship is available for this Syft-only component."
                ),
            )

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
        """Build the factual data used by Agent 5, without inventing values."""
        sbom = state["sbom"]
        vuln_result = state.get("vuln_result")
        vulnerabilities = (
            vuln_result.vulnerabilities if vuln_result is not None else []
        )

        # A3: keep the four reachability states distinct.
        findings = state.get("findings") or {}
        counts = reachability.summarise(findings.values())

        # A2: distinguish queried sources from skipped sources.
        availability = state.get("availability") or {}
        queried = sorted(
            name for name, entry in availability.items()
            if entry.status.value != "SKIPPED"
        )
        skipped = sorted(
            name for name, entry in availability.items()
            if entry.status.value == "SKIPPED"
        )

        # A4: aggregate the actual remediation decisions.
        remediation_items = list(
            (state.get("remediation_items") or {}).values()
        )
        priority_counts = {
            priority: sum(
                1 for item in remediation_items
                if item.risk_priority.value == priority
            )
            for priority in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
        }

        facts = [
            # A1: SBOM
            ReportFact(
                fact_id="n_components",
                label="Composants",
                value_type="COUNT",
                value=sbom.quality.n_components,
                source_ref="a1_build.sbom.quality.n_components",
            ),
            ReportFact(
                fact_id="n_unknown_versions",
                label="Versions inconnues",
                value_type="COUNT",
                value=sbom.quality.n_unknown_versions,
                source_ref="a1_build.sbom.quality.n_unknown_versions",
            ),
            ReportFact(
                fact_id="sbom_status",
                label="Qualité du SBOM",
                value_type="STATUS",
                value=sbom.quality.status.value,
                source_ref="a1_build.sbom.quality.status",
            ),

            # A2: vulnerabilities and source coverage
            ReportFact(
                fact_id="n_vulns",
                label="Vulnérabilités",
                value_type="COUNT",
                value=len(vulnerabilities),
                source_ref="a2_consolidate.vuln_result",
            ),
            ReportFact(
                fact_id="n_sources_queried",
                label="Sources interrogées",
                value_type="COUNT",
                value=len(queried),
                source_ref="a2.availability",
            ),
            ReportFact(
                fact_id="n_sources_skipped",
                label="Sources ignorées",
                value_type="COUNT",
                value=len(skipped),
                source_ref="a2.availability",
            ),
            ReportFact(
                fact_id="sources_queried",
                label="Liste des sources interrogées",
                value_type="TEXT",
                value=", ".join(queried) if queried else "aucune",
                source_ref="a2.availability",
            ),
            ReportFact(
                fact_id="sources_skipped",
                label="Liste des sources ignorées",
                value_type="TEXT",
                value=", ".join(skipped) if skipped else "aucune",
                source_ref="a2.availability",
            ),

            # A3: reachability
            ReportFact(
                fact_id="n_reachable",
                label="Atteignabilités démontrées",
                value_type="COUNT",
                value=counts["REACHABLE"],
                source_ref="a3.findings.REACHABLE",
            ),
            ReportFact(
                fact_id="n_potentially_used",
                label="Composants potentiellement utilisés",
                value_type="COUNT",
                value=counts["POTENTIALLY_USED"],
                source_ref="a3.findings.POTENTIALLY_USED",
            ),
            ReportFact(
                fact_id="n_not_demonstrated",
                label="Composants sans chemin démontré",
                value_type="COUNT",
                value=counts["NOT_DEMONSTRATED"],
                source_ref="a3.findings.NOT_DEMONSTRATED",
            ),
            ReportFact(
                fact_id="n_unknown",
                label="Atteignabilité inconnue",
                value_type="COUNT",
                value=counts["UNKNOWN"],
                source_ref="a3.findings.UNKNOWN",
            ),

            # A4: risk priorities
            *[
                ReportFact(
                    fact_id=f"n_priority_{priority.lower()}",
                    label=f"Priorité {priority}",
                    value_type="COUNT",
                    value=priority_counts[priority],
                    source_ref="a4.remediation_items.risk_priority",
                )
                for priority in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
            ],
            ReportFact(
                fact_id="n_remediation_items",
                label="Recommandations de remédiation",
                value_type="COUNT",
                value=len(remediation_items),
                source_ref="a4.remediation_items",
            ),
            ReportFact(
                fact_id="n_fixes_verified",
                label="Corrections vérifiées",
                value_type="COUNT",
                value=sum(1 for item in remediation_items if item.fix_verified),
                source_ref="a4.remediation_items.fix_verified",
            ),
            ReportFact(
                fact_id="n_human_review",
                label="Validations humaines nécessaires",
                value_type="COUNT",
                value=sum(
                    1 for item in remediation_items
                    if item.requires_human_validation
                ),
                source_ref="a4.remediation_items.requires_human_validation",
            ),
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
        """Validate every narrative section against the factual sheet."""
        sheet = state["fact_sheet"]
        sections = state.get("sections") or {}

        validation_errors = {}
        validation_warnings = {}

        for section_id, section in sections.items():
            errors, warnings = check_a5_text(section, sheet)

            if errors:
                validation_errors[section_id] = errors

            if warnings:
                validation_warnings[section_id] = warnings

        return {
            "a5_validation_errors": validation_errors,
            "a5_validation_warnings": validation_warnings,
        }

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
            Node.A1_BUILD: self.a1_build, Node.A1_SYFT: self.a1_syft,
            Node.A2_PLAN: self.a2_plan,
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
    # A5 narrative validation is independent from the technical scan status.
    sections = state.get("sections") or {}
    validation_errors = state.get("a5_validation_errors") or {}
    validation_warnings = state.get("a5_validation_warnings") or {}

    missing = [
    name for name in REQUIRED_SECTIONS
    if name not in sections or sections[name] is None
    ]

    narrative_validation = {
        "status": (
            "VALIDATED"
            if not missing and not validation_errors
            else "INVALID"
        ),
        "required_sections": list(REQUIRED_SECTIONS),
        "missing_sections": missing,
        "invalid_sections": {
            name: errors
            for name, errors in sorted(validation_errors.items())
        },
        "warnings": {
            name: warnings
            for name, warnings in sorted(validation_warnings.items())
        },
    }

    severities: dict[str, int] = {}
    for vulnerability in vulnerabilities:
        label = cvss_service.severity_label(cvss_service.worst(vulnerability.cvss))
        severities[label] = severities.get(label, 0) + 1

    priorities: dict[str, int] = {}
    for item in items.values():
        priorities[item.risk_priority.value] = priorities.get(item.risk_priority.value, 0) + 1

    components_json = [c.model_dump(mode="json") for c in sbom.components]
    vulnerabilities_json = [v.model_dump(mode="json") for v in vulnerabilities]
    findings_json = {key: f.model_dump(mode="json") for key, f in findings.items()}
    by_type = metrics_service.breakdown(components_json, vulnerabilities_json,
                                        findings_json)

    return {
        "scan_id": scan_id,
        "target": str(root),
        "status": state["run_status"].value,
        "narrative_validation": narrative_validation,
        "tool_version": "0.1.0",
        "coverage": {
            "sources_queried": sorted(
                name for name, entry in (state.get("availability") or {}).items()
                if entry.status.value != "SKIPPED"),
            "sources_not_implemented": sorted(
                {name for name, entry in (state.get("availability") or {}).items()
                 if entry.status.value == "SKIPPED"}
                | {name for name in ("GHSA",)
                   if name not in (state.get("availability") or {})}),
            "reachability_level": "PACKAGE_LEVEL",
            "llm_used": False,
            "notes": state["a2_issues"].coverage_notes if state.get("a2_issues") else [],
        },
        "sbom": {
           "quality": sbom.quality.model_dump(mode="json"),
           "components": components_json,
           "edges": [list(edge) for edge in sbom.edges],
           "resolution_mode": sbom.resolution_mode,
           "conditional_edges": [
               edge.model_dump(mode="json")
               for edge in sbom.conditional_edges
            ],
        },
        "vulnerabilities": vulnerabilities_json,
        "findings": findings_json,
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
            # Le coeur du sujet : un avis sur une dependance directe et un avis sur une
            # transitive ne se traitent pas de la meme facon.
            "by_dependency_type": by_type,
            "dependency_graph_observed": metrics_service.has_graph(by_type),
            # OSV rapporte la meme faille sous GHSA et sous PYSEC : compter les avis
            # revient a compter certaines failles deux fois. Les deux chiffres sont
            # publies, aucun ne remplace l'autre.
            "distinct_vulnerabilities": metrics_service.distinct_vulnerabilities(
                vulnerabilities_json),
        },
        "errors": [e.model_dump(mode="json") for e in (state.get("errors") or [])],
        "counters": state.get("counters") or {},
    }


# ------------------------------------------------------------------------ run
def syft_section(root: Path, components: list[dict]) -> dict:
    """Le second avis de Syft sur l'inventaire, ou la raison de son absence.

    Syft ne remplace jamais le generateur du projet : il sert a voir ce qu'il aurait
    manque. L'absence de l'outil est un resultat, pas une panne, et elle est ecrite.
    """
    result = syft.scan(root)
    section = {"queried": True, "available": result.available,
               "tool_version": result.tool_version,
               "spec_version": result.spec_version,
               "duration_s": result.duration_s, "error": result.error,
               "n_components": len(result.components)}
    if result.ok:
        section["comparison"] = syft.compare(components, result.components)
    return section



def grype_result_section(
    result: grype.GrypeResult,
    vulnerabilities: list[dict],
) -> dict:
    """Construit la section du rapport depuis le résultat A2, sans rescanner."""

    section = {
        "queried": True,
        "available": result.available,
        "tool_version": result.tool_version,
        "duration_s": result.duration_s,
        "error": result.error,
        "n_matches": len(result.matches),
        "matches": [
            {
                "vuln_id": match.vuln_id,
                "package": match.package,
                "version": match.version,
                "purl": match.purl,
                "severity": match.severity,
                "fixed_versions": match.fixed_versions,
                "aliases": match.aliases,
                "data_source": match.data_source,
            }
            for match in result.matches
        ],
    }

    if result.ok:
        section["comparison"] = grype.compare(
            vulnerabilities,
            result.matches,
        )

    return section


def run_scan(root: Path, settings: Settings, *, scan_id: str = "scan",
             use_nvd: bool = False, nvd_max: int = DEFAULT_MAX_CVES,
             use_syft: bool = False, use_grype: bool = False,
             python_version: Optional[str] = None,
             resolution_mode: str = "selected") -> dict:


    if resolution_mode == "all_variants" and python_version is not None:
        raise ValueError(
            "--python-version ne peut pas être utilisé avec "
            "--resolution-mode all_variants."
        )
    environment = (
        TargetEnvironment(python_version=python_version)
        if python_version is not None else None
    )
    target = AnalysisTarget(
        target_type="REPOSITORY",
        location=str(root),
        environment=environment,
        resolution_mode=resolution_mode,
    )
    sources = ["OSV", "NVD"] if use_nvd else ["OSV"]
    config = RunConfig(enabled_sources=sources, interactive=False)
    with HttpClient(settings=settings) as http:
        key = settings.nvd_api_key.get_secret_value() if settings.has_nvd_key else None
        nvd = NvdClient(http, api_key=key) if use_nvd else None
        nodes = RealNodes(
            root,
            settings,
            OsvClient(http),
            nvd=nvd,
            nvd_max=nvd_max,
            use_grype=use_grype,
        )
        graph = build_scan_graph(nodes.mapping())
        state = graph.invoke(
            new_state(scan_id, target, config, use_syft=use_syft),
            runnable_config(scan_id, config),
        )
    report = build_report(scan_id, root, state)
    report["cyclonedx"] = nodes.cyclonedx
    # Le résultat Syft provient désormais du nœud A1_SYFT.
    report["syft"] = state.get(
        "syft_result",
        {
            "queried": False,
            "available": False,
            "status": "NOT_REQUESTED",
            "tool_version": None,
            "spec_version": None,
            "duration_s": 0.0,
            "error": None,
            "n_components": 0,
            "comparison": None,
            "components": [],
        },
    )
    # Grype analyse le SBOM que l'on vient de produire. Il est ecrit dans un fichier
    # temporaire plutot que d'attendre l'ecriture finale : run_scan reste ainsi
    # utilisable seul, notamment par le script d'evaluation.
    report["grype"] = {"queried": False}
    if use_grype:
        result = nodes.grype_result

        if result is None:
            result = grype.GrypeResult(
                available=grype.available(),
                matches=[],
                tool_version=None,
                duration_s=0.0,
                error="Aucun résultat Grype retourné par A2.",
            )

        report["grype"] = grype_result_section(
            result,
            [
                vulnerability.model_dump(mode="json")
                for vulnerability
                in nodes.grype_comparison_vulnerabilities
            ],
        )
    return report



def rerender(scan_json: Path) -> dict[str, Path]:
    """Regenerer les rapports sans relancer les analyses."""
    """Régénère les rapports à partir d'un `scan.json` déjà écrit.

    Utile pour deux cas : un scan produit avant l'arrivée du PDF, et la demande de
    rapport depuis le tableau de bord — qui n'a pas le droit de produire le document
    lui-même, la couche `reporting` ne lui étant pas accessible.

    Le scan n'est **pas** rejoué : les chiffres restent exactement ceux du scan d'origine."""

    report = json.loads(scan_json.read_text(encoding="utf-8"))

    grype_path = scan_json.with_name("grype-results.json")
    if grype_path.is_file():
        report["grype_results"] = json.loads(
            grype_path.read_text(encoding="utf-8")
        )
    else:
        report["grype_results"] = []

    produced = {
        "html": scan_json.with_name("rapport.html"),
        "pdf": pdf_report.render(
            report, scan_json.with_name("rapport.pdf")
        ),
    }

    produced["html"].write_text(
        html_report.render(report),
        encoding="utf-8",
    )
    return produced



def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agenticsbom",
        description="Analyse a Python project: SBOM, vulnerabilities, reachability.")
    sub = parser.add_subparsers(dest="command", required=True)

    render = sub.add_parser(
        "report", help="regenerate the HTML and PDF reports from an existing scan.json")
    render.add_argument("--scan-json", required=True,
                        help="path of the scan.json to re-render")
    

    scan = sub.add_parser("scan", help="scan a project directory")
    scan.add_argument("--path", required=True, help="directory of the project to analyse")
    scan.add_argument("--output", help="where to write the JSON result")
    scan.add_argument("--scan-id", default="scan")
    scan.add_argument(
        "--python-version",
        help=(
            "version Python cible pour résoudre les dépendances "
            "conditionnelles (ex: 3.11)"
        ),
    )
    scan.add_argument(
        "--resolution-mode",
        choices=("selected", "all_variants"),
        default="selected",
        help=(
            "mode de résolution des dépendances : "
            "selected (environnement Python ciblé) ou "
            "all_variants (toutes les variantes du lockfile UV)"
        ),
    )
    scan.add_argument("--allow-any-path", action="store_true",
                      help="skip the allowed-roots check (local use only)")
    scan.add_argument("--nvd", action="store_true",
                      help="enrichir avec NVD (nombre de CVE limite par --nvd-max)")
    scan.add_argument("--nvd-max", type=int, default=DEFAULT_MAX_CVES,
                      help=f"nombre maximum de CVE selectionnes pour NVD sur le scan (defaut {DEFAULT_MAX_CVES})")
    scan.add_argument("--grype", action="store_true",
                      help="analyser le SBOM produit avec Grype : troisieme source et "
                           "reference externe. Grype doit etre installe")
    scan.add_argument(
       "--syft",
        action="store_true",
        help="completer l'inventaire avec Syft ; les composants supplementaires "
             "peuvent etre analyses par OSV. Syft doit etre installe",
    )
    args = parser.parse_args(argv)
    settings = load_settings()

    if args.command == "report":
        source = Path(args.scan_json)
        if not source.is_file():
            print(f"not a file: {source}", file=sys.stderr)
            return 2
        try:
            produced = rerender(source)
        except (OSError, ValueError, KeyError) as exc:
            print(f"rapport impossible : {exc}", file=sys.stderr)
            return 2
        for label, path in produced.items():
            print(f"rapport {label.upper():<5}: {path}")
        return 0

    try:
        root = (check_shape(args.path) if args.allow_any_path
                else resolve_under_roots(args.path, settings.allowed_scan_roots))
    except PathNotAllowed as exc:
        print(f"path refused: {exc}", file=sys.stderr)
        return 2
    if not root.is_dir():
        print(f"not a directory: {root}", file=sys.stderr)
        return 2

    try:
        report = run_scan(
            root,
            settings,
            scan_id=args.scan_id,
            use_nvd=args.nvd,
            nvd_max=args.nvd_max,
            use_syft=args.syft,
            use_grype=args.grype,
            python_version=args.python_version,
            resolution_mode=args.resolution_mode,
        )
    except ValueError as exc:
        print(f"scan impossible : {exc}", file=sys.stderr)
        return 2
    
    ensure_directories(settings)
    destination = Path(args.output) if args.output else settings.scan_dir(args.scan_id) / "scan.json"
    destination.parent.mkdir(parents=True, exist_ok=True)

    
    document = report.pop("cyclonedx", None)

    # Extraire les résultats détaillés de Grype.
    grype_section_data = report.get("grype") or {}
    grype_matches = grype_section_data.pop("matches", [])

    # Sauvegarder les résultats détaillés dans un fichier indépendant.
    grype_path = destination.with_name("grype-results.json")

    if grype_section_data.get("queried") and grype_section_data.get("available"):
        grype_path.write_text(
        json.dumps(grype_matches, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    else:
        grype_path.unlink(missing_ok=True)

    # Sauvegarder le rapport principal sans dupliquer les résultats Grype.
    destination.write_text(
    json.dumps(report, indent=2, ensure_ascii=False),
    encoding="utf-8",
)

    # Réinjecter les résultats pour générer les rapports HTML et PDF.
    report["grype_results"] = grype_matches

    sbom_path = destination.with_name("sbom.cdx.json")

    if document is not None:
        sbom_path.write_text(
        cyclonedx.dumps(document),
        encoding="utf-8",
    )

    html_path = destination.with_name("rapport.html")
    html_path.write_text(
    html_report.render(report),
    encoding="utf-8",)

    pdf_path = pdf_report.render(
    report,
    destination.with_name("rapport.pdf"),)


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
    print(f"rapport PDF       : {pdf_path}")
    section = report.get("syft") or {}
    if section.get("queried"):
        if section.get("comparison"):
            c = section["comparison"]
            print(f"syft {section.get('tool_version')}  : {c['syft']} composants, "
                  f"{c['common']} en commun, {c['n_only_ours']} seulement ici, "
                  f"{c['n_only_syft']} seulement chez syft")
        else:
            print(f"syft              : indisponible ({section.get('error')})")

    distinct = report["metrics"].get("distinct_vulnerabilities") or {}
    if distinct.get("duplicate_records"):
        print(f"avis distincts    : {distinct['distinct']} vulnerabilites derriere "
              f"{distinct['reported']} avis "
              f"({distinct['duplicate_records']} rapportes deux fois par OSV)")

    section = report.get("grype") or {}
    if section.get("queried"):
        if section.get("comparison"):
            c = section["comparison"]
            print(f"grype {section.get('tool_version')} : {c['grype']} avis, "
                  f"{c['n_only_grype']} que nous n'avons pas, "
                  f"{c['n_only_ours']} que grype n'a pas")
        else:
            print(f"grype             : indisponible ({section.get('error')})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
