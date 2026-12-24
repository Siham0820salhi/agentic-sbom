"""The scan graph: the only module that knows LangGraph exists.

It contains no decision of its own. Every choice was made by the pure functions of
`routing.py`; this module translates them into edges, and translates a fan-out plan
into `Send` objects. Keeping it that thin is what makes the logic testable without the
library, and what makes a change of orchestration framework a local matter.

The nodes are injected, not defined here. `build_scan_graph({...})` takes one callable
per node name, so the same structure runs with fake nodes (tests, task E6-06) and with
the real agents (task E7-07) without a single edge changing.

Two constraints of LangGraph that shape the design:

- a node reached by `Send` receives **only its payload**, never the whole state; the
  planners of `routing.py` therefore build self-sufficient tasks;
- a router that returns an empty list leaves its join node unexecuted; `dispatch()`
  returns the join node name instead, and the conditional edges below always go
  through it.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping, Optional, Union

from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

from agenticsbom.orchestration.routing import (
    FanOut,
    Node,
    dispatch,
    plan_enrichment,
    plan_reachability,
    plan_remediation,
    plan_source_queries,
    route_after_a1,
    route_after_a1_build,
    route_after_a2,
    route_after_a3,
    route_after_a4,
    route_after_a5,
)
from agenticsbom.orchestration.state import ScanState

NodeFn = Callable[..., Mapping[str, Any]]

#: Every node of the graph, in the order of the design (step 7, section 3).
NODE_NAMES: tuple[str, ...] = (
    Node.A1_DETECT, Node.A1_CHOOSE, Node.A1_BUILD, Node.A1_SYFT,
    Node.A2_PLAN, Node.A2_QUERY_SOURCE, Node.A2_MERGE, Node.A2_ENRICH,
    Node.A2_CONSOLIDATE, Node.A2_RECONCILE,
    Node.A3_ANALYZE_VULN, Node.A3_COLLECT,
    Node.A4_PLAN_VULN, Node.A4_CONSOLIDATE,
    Node.HUMAN_REVIEW,
    Node.A5_FACTS, Node.A5_NARRATE, Node.A5_VALIDATE, Node.A5_EXPORT,
    Node.FINALIZE,
)

#: Safety net only. Loops have their own counters (routing.py); this catches a bug.
DEFAULT_RECURSION_LIMIT = 50


def _as_edges(plan: FanOut) -> Union[str, list[Send]]:
    """A fan-out plan becomes either tasks to send, or the name of the join node."""
    result = dispatch(plan)
    if isinstance(result, str):
        return result
    return [Send(node, payload) for node, payload in result]


def _after_a1(state: ScanState) -> str:
    return route_after_a1(state)


def _after_a1_build(state: ScanState) -> str:
    return route_after_a1_build(state)


def _fan_out_sources(state: ScanState) -> Union[str, list[Send]]:
    return _as_edges(plan_source_queries(state))


def _fan_out_enrichment(state: ScanState) -> Union[str, list[Send]]:
    return _as_edges(plan_enrichment(state))


def _after_a2(state: ScanState) -> Union[str, list[Send]]:
    """Either leave A2 (stop, or go straight to the report), or fan out by
    vulnerability. The two decisions stay separate: the choice is in `route_after_a2`,
    the shape of the parallel step is in `plan_reachability`."""
    destination = route_after_a2(state)
    if destination != Node.A3_ANALYZE_VULN:
        return destination
    return _as_edges(plan_reachability(state))


def _after_a3(state: ScanState) -> Union[str, list[Send]]:
    destination = route_after_a3(state)
    if destination != Node.A4_PLAN_VULN:
        return destination
    return _as_edges(plan_remediation(state))


def _after_a4(state: ScanState) -> str:
    return route_after_a4(state)


def _after_a5(state: ScanState) -> str:
    return route_after_a5(state)


def build_scan_graph(
    nodes: Mapping[str, NodeFn],
    *,
    checkpointer: Any = None,
    name: str = "agenticsbom-scan",
):
    """Wire the graph and compile it.

    `nodes` must provide exactly one callable per name of `NODE_NAMES`. Missing or
    unknown names are refused here, loudly, rather than producing a graph with a dead
    branch nobody notices.
    """
    missing = [node for node in NODE_NAMES if node not in nodes]
    unknown = [node for node in nodes if node not in NODE_NAMES]
    if missing:
        raise ValueError(f"missing node implementation(s): {', '.join(missing)}")
    if unknown:
        raise ValueError(f"unknown node name(s): {', '.join(unknown)}")

    builder = StateGraph(ScanState)
    for node_name in NODE_NAMES:
        builder.add_node(node_name, nodes[node_name])

    # --- agent 1 -----------------------------------------------------------
    builder.add_edge(START, Node.A1_DETECT)
    builder.add_edge(Node.A1_DETECT, Node.A1_CHOOSE)
    builder.add_edge(Node.A1_CHOOSE, Node.A1_BUILD)

    builder.add_conditional_edges(
        Node.A1_BUILD,
        _after_a1_build,
        [Node.A1_SYFT, Node.A2_PLAN, Node.FINALIZE],
    )

    builder.add_conditional_edges(
        Node.A1_SYFT,
        _after_a1,
        [Node.A2_PLAN, Node.FINALIZE],
    )

    # --- agent 2: two fan-out steps ---------------------------------------
    builder.add_conditional_edges(
        Node.A2_PLAN, _fan_out_sources, [Node.A2_QUERY_SOURCE, Node.A2_MERGE]
    )
    builder.add_edge(Node.A2_QUERY_SOURCE, Node.A2_MERGE)
    builder.add_conditional_edges(
        Node.A2_MERGE, _fan_out_enrichment, [Node.A2_ENRICH, Node.A2_CONSOLIDATE]
    )
    builder.add_edge(Node.A2_ENRICH, Node.A2_CONSOLIDATE)
    builder.add_edge(Node.A2_CONSOLIDATE, Node.A2_RECONCILE)
    builder.add_conditional_edges(
        Node.A2_RECONCILE, _after_a2,
        [Node.A3_ANALYZE_VULN, Node.A3_COLLECT, Node.A5_FACTS, Node.FINALIZE],
    )

    # --- agent 3 -----------------------------------------------------------
    builder.add_edge(Node.A3_ANALYZE_VULN, Node.A3_COLLECT)
    builder.add_conditional_edges(
        Node.A3_COLLECT, _after_a3,
        [Node.A4_PLAN_VULN, Node.A4_CONSOLIDATE, Node.FINALIZE],
    )

    # --- agent 4 and human review -----------------------------------------
    builder.add_edge(Node.A4_PLAN_VULN, Node.A4_CONSOLIDATE)
    builder.add_conditional_edges(
        Node.A4_CONSOLIDATE, _after_a4,
        [Node.HUMAN_REVIEW, Node.A5_FACTS, Node.FINALIZE],
    )
    builder.add_edge(Node.HUMAN_REVIEW, Node.A5_FACTS)

    # --- agent 5 -----------------------------------------------------------
    builder.add_edge(Node.A5_FACTS, Node.A5_NARRATE)
    builder.add_edge(Node.A5_NARRATE, Node.A5_VALIDATE)
    builder.add_conditional_edges(
        Node.A5_VALIDATE, _after_a5, [Node.A5_NARRATE, Node.A5_EXPORT]
    )
    builder.add_edge(Node.A5_EXPORT, Node.FINALIZE)
    builder.add_edge(Node.FINALIZE, END)

    return builder.compile(checkpointer=checkpointer, name=name)


def runnable_config(
    scan_id: str,
    run_config: Any,
    *,
    recursion_limit: int = DEFAULT_RECURSION_LIMIT,
) -> dict[str, Any]:
    """The configuration passed at invocation time.

    `thread_id` is the scan identifier, so a checkpoint belongs to one scan and a
    resume finds it again. `max_concurrency` limits the graph's own tasks; the rate
    limit per API lives in `tools/` and is a different, complementary limit.
    """
    return {
        "configurable": {"thread_id": scan_id},
        "max_concurrency": getattr(run_config, "max_concurrency", 4),
        "recursion_limit": recursion_limit,
    }


__all__ = [
    "NODE_NAMES", "DEFAULT_RECURSION_LIMIT", "NodeFn",
    "build_scan_graph", "runnable_config",
]
