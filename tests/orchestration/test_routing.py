"""Router tests (task E6-02).

Routers are pure functions, so each decision is checked on its own, without LangGraph
and without running a node. The last class is the one that matters most: it walks every
planner of the graph and proves none of them can fall into the empty fan-out trap.
"""
from datetime import datetime, timezone

import pytest

from agenticsbom.orchestration import routing
from agenticsbom.orchestration.routing import (
    MAX_NARRATION_ATTEMPTS, PLANNERS, REQUIRED_SECTIONS, ROUTERS,
    FanOut, Node, collect_cve_ids, dispatch, invalid_sections, missing_sections,
    plan_enrichment, plan_reachability, plan_remediation, plan_source_queries,
    route_after_a1,route_after_a1_build, route_after_a2, route_after_a3, route_after_a4, route_after_a5,
)
from agenticsbom.orchestration.state import item_key, merge_by_key, new_state
from agenticsbom.services import remediation
from agenticsbom.runtime.contracts import RunConfig, SourceRawResult
from agenticsbom.schemas import (
    A5Section, AnalysisTarget, ReachabilityFinding, SourceAvailability,
    VulnerabilityResult,
)
from helpers import comp, finding_kwargs, make_sbom, make_vuln


def finding(status="UNKNOWN"):
    return ReachabilityFinding(**finding_kwargs(status=status))

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
TARGET = AnalysisTarget(target_type="REPOSITORY", location="C:/projects/demo")
NODE_NAMES = {value for name, value in vars(Node).items() if not name.startswith("_")}


def state(**over):
    base = new_state("s-1", TARGET, over.pop("run_config", RunConfig()))
    base.update(over)
    return base


def vuln_result(*vulns):
    return VulnerabilityResult(
        vulnerabilities=list(vulns),
        availability=[SourceAvailability(source="OSV", status="OK")],
        sbom_quality="COMPLETE",
    )


def raw(source, advisory_ids):
    return SourceRawResult(source=source, status="OK", queried_at=NOW,
                           n_records=len(advisory_ids), advisory_ids=list(advisory_ids))


def section(name):
    return A5Section(section_id=name, text_fr="Texte de gabarit.", generated_by="TEMPLATE")


# ====================================================================== FanOut
class TestFanOut:
    def test_a_plan_must_name_its_join_node(self):
        with pytest.raises(ValueError, match="task node and a join node"):
            FanOut(node=Node.A2_QUERY_SOURCE, join="")

    def test_join_must_differ_from_the_task_node(self):
        with pytest.raises(ValueError, match="must differ"):
            FanOut(node=Node.A2_ENRICH, join=Node.A2_ENRICH)

    def test_empty_plan(self):
        plan = FanOut(node=Node.A2_QUERY_SOURCE, join=Node.A2_MERGE)
        assert plan.is_empty and len(plan) == 0

    def test_plan_with_items(self):
        plan = FanOut(node=Node.A2_QUERY_SOURCE, join=Node.A2_MERGE,
                      items=({"source": "OSV"}, {"source": "GHSA"}))
        assert not plan.is_empty and len(plan) == 2


# ==================================================== the empty fan-out trap
class TestEmptyFanOutTrap:
    """The trap verified in the step 7 trial: an empty list of tasks means the join
    node is never executed and the graph stops in silence."""

    def test_dispatch_of_an_empty_plan_returns_the_join_node(self):
        plan = FanOut(node=Node.A2_QUERY_SOURCE, join=Node.A2_MERGE)
        assert dispatch(plan) == Node.A2_MERGE

    def test_dispatch_never_returns_an_empty_list(self):
        assert dispatch(FanOut(node=Node.A3_ANALYZE_VULN, join=Node.A3_COLLECT)) != []

    def test_dispatch_of_a_filled_plan_returns_tasks(self):
        plan = FanOut(node=Node.A2_QUERY_SOURCE, join=Node.A2_MERGE,
                      items=({"source": "OSV"},))
        assert dispatch(plan) == [(Node.A2_QUERY_SOURCE, {"source": "OSV"})]

    @pytest.mark.parametrize("planner", PLANNERS, ids=lambda f: f.__name__)
    def test_every_planner_survives_an_empty_state(self, planner):
        """The decisive test: on a state where nothing was found, each planner must
        send the graph to its join node, not to nowhere."""
        plan = planner(state())
        assert plan.is_empty
        destination = dispatch(plan)
        assert isinstance(destination, str) and destination in NODE_NAMES

    @pytest.mark.parametrize("planner", PLANNERS, ids=lambda f: f.__name__)
    def test_every_planner_names_a_known_join_node(self, planner):
        assert planner(state()).join in NODE_NAMES

    @pytest.mark.parametrize("router", ROUTERS, ids=lambda f: f.__name__)
    def test_every_router_returns_a_known_node(self, router):
        assert router(state()) in NODE_NAMES


# ================================================================ after A1
class TestRouteAfterA1:
    def test_complete_sbom_continues(self):
        assert route_after_a1(state(sbom=make_sbom())) == Node.A2_PLAN

    def test_partial_sbom_continues(self):
        """A partial SBOM is not a reason to stop; the coverage is carried to A2."""
        sbom = make_sbom(status="PARTIAL", qkw={"limitations": ["versions manquantes"]})
        assert route_after_a1(state(sbom=sbom)) == Node.A2_PLAN

    def test_insufficient_data_stops(self):
        sbom = make_sbom(status="INSUFFICIENT_DATA",
                         qkw={"limitations": ["aucun fichier de dépendances"]})
        assert route_after_a1(state(sbom=sbom)) == Node.FINALIZE

    def test_missing_sbom_stops(self):
        """The node failed: there is nothing to analyse."""
        assert route_after_a1(state()) == Node.FINALIZE

    def test_stop_after_a1_is_honoured(self):
        config = RunConfig(stop_after="a1")
        assert route_after_a1(state(run_config=config, sbom=make_sbom())) == Node.FINALIZE

    def test_syft_is_selected_when_enabled(self):
        assert (
            route_after_a1_build(
            state(sbom=make_sbom(), use_syft=True)
            )
            == Node.A1_SYFT
        )


    def test_syft_is_skipped_when_disabled(self):
        assert (
            route_after_a1_build(
            state(sbom=make_sbom(), use_syft=False)
            )
            == Node.A2_PLAN
        )


    def test_insufficient_sbom_still_runs_syft(self):
        sbom = make_sbom(
            status="INSUFFICIENT_DATA",
            qkw={"limitations": ["Insufficient SBOM data for analysis"]},
        )
        assert route_after_a1_build(
            state(sbom=sbom, use_syft=True)
        ) == Node.A1_SYFT


    def test_missing_sbom_still_runs_syft(self):
        assert route_after_a1_build(
            state(use_syft=True)
        ) == Node.A1_SYFT


    def test_stop_after_a1_still_runs_syft_when_enabled(self):
        config = RunConfig(stop_after="a1")
        assert (
            route_after_a1_build(
                state(
                    run_config=config,
                    sbom=make_sbom(),
                    use_syft=True,
                )
            )
            == Node.A1_SYFT
        )

# ================================================================ after A2
class TestRouteAfterA2:
    def test_vulnerabilities_go_to_reachability(self):
        assert route_after_a2(state(vuln_result=vuln_result(make_vuln()))) == Node.A3_ANALYZE_VULN

    def test_no_vulnerability_still_produces_a_report(self):
        """Zero vulnerability is a result, not a reason to stop: the report must say
        whether that result is conclusive."""
        assert route_after_a2(state(vuln_result=vuln_result())) == Node.A5_FACTS

    def test_missing_result_goes_to_the_report(self):
        assert route_after_a2(state()) == Node.A5_FACTS

    def test_stop_after_a2_is_honoured(self):
        """Used by the evaluation to compare detection alone with Grype."""
        config = RunConfig(stop_after="a2")
        assert route_after_a2(state(run_config=config,
                                    vuln_result=vuln_result(make_vuln()))) == Node.FINALIZE


# ================================================================ after A3
class TestRouteAfterA3:
    def test_findings_go_to_remediation(self):
        assert route_after_a3(state()) == Node.A4_PLAN_VULN

    def test_stop_after_a3_is_honoured(self):
        assert route_after_a3(state(run_config=RunConfig(stop_after="a3"))) == Node.FINALIZE


# ================================================================ after A4
class TestRouteAfterA4:
    def test_interactive_with_items_goes_to_review(self):
        config = RunConfig(interactive=True)
        assert route_after_a4(state(run_config=config,
                                    review_queue=["r-1"])) == Node.HUMAN_REVIEW

    def test_interactive_without_items_skips_review(self):
        config = RunConfig(interactive=True)
        assert route_after_a4(state(run_config=config, review_queue=[])) == Node.A5_FACTS

    def test_non_interactive_never_interrupts(self):
        """Mandatory for the tests and for the evaluation: the items stay pending in
        the report instead of blocking the run."""
        assert route_after_a4(state(review_queue=["r-1", "r-2"])) == Node.A5_FACTS

    def test_stop_after_a4_is_honoured(self):
        config = RunConfig(stop_after="a4", interactive=True)
        assert route_after_a4(state(run_config=config, review_queue=["r-1"])) == Node.FINALIZE


# ================================================================ after A5
# ================================================================ after A5
class TestRouteAfterA5:
    def complete_sections(self):
        return {name: section(name) for name in REQUIRED_SECTIONS}

    def test_missing_sections_are_retried(self):
        assert route_after_a5(state(sections={})) == Node.A5_NARRATE

    def test_retry_stops_at_the_cap(self):
        counters = {"a5_narrate_attempts": MAX_NARRATION_ATTEMPTS}
        assert route_after_a5(
            state(sections={}, counters=counters)
        ) == Node.A5_EXPORT

    def test_one_attempt_left(self):
        counters = {"a5_narrate_attempts": MAX_NARRATION_ATTEMPTS - 1}
        assert route_after_a5(
            state(sections={}, counters=counters)
        ) == Node.A5_NARRATE

    def test_complete_narration_exports(self):
        assert route_after_a5(
            state(sections=self.complete_sections())
        ) == Node.A5_EXPORT

    def test_missing_sections_are_listed_in_report_order(self):
        produced = {REQUIRED_SECTIONS[0]: section(REQUIRED_SECTIONS[0])}
        assert missing_sections(state(sections=produced)) == list(
            REQUIRED_SECTIONS[1:]
        )

    def test_invalid_section_is_retried(self):
        errors = {
            "executive_summary": [
                "number or version not supported by the fact sheet"
            ]
        }
        assert route_after_a5(
            state(
                sections=self.complete_sections(),
                a5_validation_errors=errors,
            )
        ) == Node.A5_NARRATE

    def test_all_invalid_sections_are_identified(self):
        errors = {
            "remediation": ["unsupported number"],
            "executive_summary": ["unknown advisory"],
        }
        assert invalid_sections(
            state(a5_validation_errors=errors)
        ) == ["executive_summary", "remediation"]

    def test_invalid_section_with_one_attempt_left_is_retried(self):
        errors = {"risk_priorities": ["unsupported number"]}
        counters = {
            "a5_narrate_attempts": MAX_NARRATION_ATTEMPTS - 1
        }

        assert route_after_a5(
            state(
                sections=self.complete_sections(),
                a5_validation_errors=errors,
                counters=counters,
            )
        ) == Node.A5_NARRATE

    def test_invalid_section_after_retry_cap_goes_to_export(self):
        errors = {"remediation": ["unsupported number"]}
        counters = {
            "a5_narrate_attempts": MAX_NARRATION_ATTEMPTS
        }

        assert route_after_a5(
            state(
                sections=self.complete_sections(),
                a5_validation_errors=errors,
                counters=counters,
            )
        ) == Node.A5_EXPORT

    def test_valid_sections_without_errors_export(self):
        assert route_after_a5(
            state(
                sections=self.complete_sections(),
                a5_validation_errors={},
            )
        ) == Node.A5_EXPORT

    def test_missing_sections_are_listed_in_report_order(self):
        produced = {REQUIRED_SECTIONS[0]: section(REQUIRED_SECTIONS[0])}
        assert missing_sections(state(sections=produced)) == list(
            REQUIRED_SECTIONS[1:]
        )

    def test_the_eight_sections_of_the_prompt(self):
        assert len(REQUIRED_SECTIONS) == 8
        assert "executive_summary" in REQUIRED_SECTIONS

# ============================================================ source fan-out
class TestPlanSourceQueries:
    def test_one_task_per_enabled_source(self):
        config = RunConfig(enabled_sources=["OSV", "GHSA", "GRYPE"])
        plan = plan_source_queries(state(run_config=config))
        assert [item["source"] for item in plan.items] == ["OSV", "GHSA", "GRYPE"]

    def test_the_join_is_the_merge_node(self):
        assert plan_source_queries(state()).join == Node.A2_MERGE

    def test_no_source_enabled_is_a_valid_run(self):
        """It produces no vulnerability, and the report says the coverage is empty."""
        assert dispatch(plan_source_queries(state())) == Node.A2_MERGE

    def test_the_fan_out_is_by_source_not_by_package(self):
        """OSV queries several packages in one request (querybatch)."""
        config = RunConfig(enabled_sources=["OSV"])
        assert len(plan_source_queries(state(run_config=config))) == 1

    def test_primary_sbom_packages_are_preserved(self):
        sbom = make_sbom(
            components=[
                comp(
                    "pkg:pypi/requests@2.31.0",
                    dep="UNKNOWN",
                    version="2.31.0",
                )
            ],
            edges=[],
            status="PARTIAL",
        )

        packages = routing._analysis_packages(state(sbom=sbom))

        assert len(packages) == 1
        assert packages[0]["name"] == "requests"
        assert packages[0]["version"] == "2.31.0"
        assert packages[0]["origin"] == "LOCKFILE"

    def test_syft_only_packages_are_included(self):
        packages = routing._analysis_packages(
            state(
                analysis_packages=[
                    {
                        "name": "urllib3",
                        "version": "2.2.0",
                        "purl": "pkg:pypi/urllib3@2.2.0",
                        "origin": "SYFT",
                    }
                ]
            )
        )

        assert len(packages) == 1
        assert packages[0]["name"] == "urllib3"
        assert packages[0]["origin"] == "SYFT"

    def test_duplicate_packages_are_merged_as_both(self):
        sbom = make_sbom(
            components=[
                comp(
                    "pkg:pypi/requests@2.31.0",
                    dep="UNKNOWN",
                    version="2.31.0",
                )
            ],
            edges=[],
            status="PARTIAL",
        )

        packages = routing._analysis_packages(
            state(
                sbom=sbom,
                analysis_packages=[
                    {
                        "name": "Requests",
                        "version": "2.31.0",
                        "purl": "pkg:pypi/requests@2.31.0",
                        "origin": "SYFT",
                    }
                ],
            )
        )

        assert len(packages) == 1
        assert packages[0]["origin"] == "BOTH"

    def test_syft_purl_fills_missing_primary_purl(self):
        primary_component = comp(
            "pkg:pypi/requests@2.31.0",
            dep="UNKNOWN",
            version="2.31.0",
        ).model_copy(update={"purl": ""})

        sbom = make_sbom(
            components=[primary_component],
            edges=[],
            status="PARTIAL",
        )

        packages = routing._analysis_packages(
            state(
                sbom=sbom,
                analysis_packages=[
                    {
                        "name": "requests",
                        "version": "2.31.0",
                        "purl": "pkg:pypi/requests@2.31.0",
                        "origin": "SYFT",
                    }
                ],
            )
        )

        assert len(packages) == 1
        assert packages[0]["origin"] == "BOTH"
        assert packages[0]["purl"] == "pkg:pypi/requests@2.31.0"

# ======================================================== enrichment fan-out
class TestPlanEnrichment:
    def cve_state(self, count=3, **over):
        ids = [f"CVE-2020-{1000 + i}" for i in range(count)]
        return state(source_results={"OSV": raw("OSV", ids)}, **over)

    def test_no_cve_means_no_task(self):
        assert dispatch(plan_enrichment(state())) == Node.A2_CONSOLIDATE

    def test_priority_signals_are_always_queried(self):
        sources = [item["source"] for item in plan_enrichment(self.cve_state()).items]
        assert sources == ["EPSS", "KEV"]

    def test_nvd_is_queried_when_enabled(self):
        config = RunConfig(enabled_sources=["NVD"])
        sources = [item["source"] for item in plan_enrichment(self.cve_state(run_config=config)).items]
        assert sources == ["NVD", "EPSS", "KEV"]

    def test_nvd_uses_one_task_for_all_cves(self):
        config = RunConfig(enabled_sources=["NVD"])
        plan = plan_enrichment(self.cve_state(51, run_config=config))
        nvd = [item for item in plan.items if item["source"] == "NVD"]

        assert len(nvd) == 1
        assert len(nvd[0]["cve_ids"]) == 51

        # EPSS and KEV must still receive every CVE.
        for source in ("EPSS", "KEV"):
            task = next(item for item in plan.items if item["source"] == source)
            assert len(task["cve_ids"]) == 51

    def test_identifiers_are_collected_and_sorted(self):
        ids = collect_cve_ids(self.cve_state(2))
        assert ids == ["CVE-2020-1000", "CVE-2020-1001"]

    def test_non_cve_identifiers_are_ignored(self):
        """NVD and EPSS are indexed by CVE; a GHSA or PYSEC id would return nothing."""
        results = {"OSV": raw("OSV", ["GHSA-8q59-q68h-6hv4", "PYSEC-2021-142",
                                      "CVE-2020-14343"])}
        assert collect_cve_ids(state(source_results=results)) == ["CVE-2020-14343"]

    def test_the_same_cve_from_two_sources_is_counted_once(self):
        results = {"OSV": raw("OSV", ["CVE-2020-14343"]),
                   "GRYPE": raw("GRYPE", ["CVE-2020-14343"])}
        assert collect_cve_ids(state(source_results=results)) == ["CVE-2020-14343"]


# ======================================================= per-vulnerability
class TestPerVulnerabilityPlans:
    def two_vulns(self):
        return vuln_result(make_vuln(), make_vuln(vuln_id="CVE-2021-0001",
                                                  cve_id="CVE-2021-0001"))

    def test_reachability_one_task_per_vulnerability(self):
        plan = plan_reachability(state(vuln_result=self.two_vulns()))
        assert len(plan) == 2 and plan.join == Node.A3_COLLECT

    def test_grype_only_vulnerability_is_sent_to_a3(self):
        """A Grype-only detection must not be filtered before reachability."""
        vuln = make_vuln(
            vuln_id="CVE-2025-1234",
            cve_id="CVE-2025-1234",
            purl="pkg:pypi/example@1.0",
            installed_version="1.0",
        )

        sbom = make_sbom(
            components=[
                comp(
                    vuln.purl,
                    "UNKNOWN",
                    version="1.0",
                )
            ],
            edges=[],
            status="PARTIAL",
        )

        plan = plan_reachability(
            state(
                sbom=sbom,
                vuln_result=vuln_result(vuln),
            )
        )

        assert len(plan.items) == 1

        task = plan.items[0]
        assert task["vulnerability"] is vuln
        assert task["vuln_id"] == vuln.vuln_id
        assert task["purl"] == vuln.purl
        assert task["in_primary_sbom"] is True
        assert task["key"] == item_key(vuln.vuln_id, vuln.purl)

    def test_grype_only_vulnerability_and_a3_finding_are_sent_to_a4(self):
        """A Grype-only detection must receive an A4 remediation task."""
        vuln = make_vuln(
            vuln_id="CVE-2025-1234",
            cve_id="CVE-2025-1234",
            purl="pkg:pypi/example@1.0",
            installed_version="1.0",
        )

        key = item_key(vuln.vuln_id, vuln.purl)
        a3_finding = finding(status="UNKNOWN").model_copy(
            update={
                "vuln_id": vuln.vuln_id,
                "purl": vuln.purl,
            }
        )

        plan = plan_remediation(
            state(
                vuln_result=vuln_result(vuln),
                findings={key: a3_finding},
            )
        )

        assert len(plan.items) == 1

        task = plan.items[0]
        assert task["vulnerability"] is vuln
        assert task["finding"] is a3_finding
        assert task["key"] == key
        assert task["vuln_id"] == vuln.vuln_id
        assert task["purl"] == vuln.purl

    def test_remediation_one_task_per_vulnerability(self):
        plan = plan_remediation(state(vuln_result=self.two_vulns()))
        assert len(plan) == 2 and plan.join == Node.A4_CONSOLIDATE

    def test_same_cve_on_two_versions_keeps_two_remediation_items(self):
        """Two resolved variants of one advisory must retain separate A4 plans."""
        first = make_vuln(
            installed_version="5.3",
            purl="pkg:pypi/pyyaml@5.3",
            fixed_versions=[
                {"version": "5.4", "source": "OSV", "range_type": "ECOSYSTEM"}
            ],
        )
        second = make_vuln(
            installed_version="5.3.1",
            purl="pkg:pypi/pyyaml@5.3.1",
            fixed_versions=[
                {"version": "5.5", "source": "OSV", "range_type": "ECOSYSTEM"}
            ],
        )

        assert first.vuln_id == second.vuln_id

        plan = plan_remediation(
            state(vuln_result=vuln_result(first, second))
        )

        assert len(plan.items) == 2
        assert plan.items[0]["key"] != plan.items[1]["key"]

        results = {}
        for task in plan.items:
            item = remediation.plan(task["vulnerability"], task.get("finding"))
            results = merge_by_key(results, {task["key"]: item})

        assert len(results) == 2

        first_key = item_key(first.vuln_id, first.purl)
        second_key = item_key(second.vuln_id, second.purl)

        assert results[first_key].current_version == "5.3"
        assert results[first_key].recommended_version == "5.4"

        assert results[second_key].current_version == "5.3.1"
        assert results[second_key].recommended_version == "5.5"

    def test_each_task_carries_the_reducer_key(self):
        """The task writes its result under this key, so running it twice overwrites
        instead of duplicating."""
        vuln = make_vuln()
        plan = plan_reachability(state(vuln_result=vuln_result(vuln)))
        assert plan.items[0]["key"] == item_key(vuln.vuln_id, vuln.purl)

    def test_no_vulnerability_goes_straight_to_the_join(self):
        assert dispatch(plan_reachability(state(vuln_result=vuln_result()))) == Node.A3_COLLECT


# ====================================================== self-sufficient tasks
class TestTaskPayloads:
    """A node reached by a fan-out receives only its payload, never the whole state.
    Each task must therefore carry what it needs to run."""

    def filled_state(self):
        config = RunConfig(enabled_sources=["OSV", "NVD"])
        vuln = make_vuln()
        return state(run_config=config, sbom=make_sbom(),
                     vuln_result=vuln_result(vuln),
                     source_results={"OSV": raw("OSV", ["CVE-2020-14343"])})

    @pytest.mark.parametrize("planner", PLANNERS, ids=lambda f: f.__name__)
    def test_every_task_carries_the_run_context(self, planner):
        for item in planner(self.filled_state()).items:
            assert item["scan_id"] == "s-1" and item["run_config"] is not None

    def test_a_source_query_carries_the_packages_to_look_up(self):
        plan = plan_source_queries(self.filled_state())
        assert plan.items[0]["purls"] and all(p.startswith("pkg:") for p in plan.items[0]["purls"])

    def test_a_reachability_task_carries_its_vulnerability(self):
        """The node cannot read the state, so the object travels with the task."""
        item = plan_reachability(self.filled_state()).items[0]
        assert item["vulnerability"].vuln_id == item["vuln_id"]

    def test_a_remediation_task_carries_its_finding(self):
        vuln = make_vuln()
        key = item_key(vuln.vuln_id, vuln.purl)
        base = self.filled_state()
        base["findings"] = {key: finding()}
        item = plan_remediation(base).items[0]
        assert item["finding"] is not None and item["key"] == key

    def test_a_missing_finding_is_none_not_an_absence_of_risk(self):
        item = plan_remediation(self.filled_state()).items[0]
        assert item["finding"] is None

    def test_no_secret_travels_in_a_payload(self):
        forbidden = ("key", "token", "secret", "password")
        for planner in PLANNERS:
            for item in planner(self.filled_state()).items:
                leaking = [name for name in item
                           if name != "key" and any(w in name for w in forbidden)]
                assert leaking == []


# ================================================================ inventory
class TestInventory:
    def test_planners_and_routers_are_all_listed(self):
        """A planner added later must be added here too, or it escapes the trap test."""
        exported = {name for name in routing.__all__ if name.startswith(("plan_", "route_"))}
        listed = {f.__name__ for f in PLANNERS + ROUTERS}
        assert exported == listed
