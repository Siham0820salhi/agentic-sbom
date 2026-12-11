"""Runs the pipeline over the corpus and writes the comparison tables.

The question being measured: *does reachability analysis improve the prioritisation of
transitive dependency vulnerabilities compared with package-presence detection alone?*

Two configurations over the same scans, so the comparison is exact rather than a
re-implementation of each:

- **A, presence** — every advisory touching an installed version, which is what a
  classic scanner reports;
- **B, reachability-informed** — the same advisories, split by whether the package is
  actually used in the analysed code.

What is counted as "still to look at" in B is `POTENTIALLY_USED` **plus** `UNKNOWN`.
Putting the unknowns on the side of the work to do is the conservative choice: a result
we could not establish is never counted as a win.

`NOT_DEMONSTRATED` is **not** a false positive of A. It means no usage path was
demonstrated in the analysed scope, which is a reason to look later, not a proof that
the advisory is irrelevant. The tables say "deprioritised", never "dismissed".

Usage:  python evaluation/run_evaluation.py [--corpus evaluation/corpus]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agenticsbom.cli import run_scan  # noqa: E402
from agenticsbom.config import Settings  # noqa: E402


def percentage(part: int, whole: int) -> str:
    return f"{100.0 * part / whole:.0f} %" if whole else "n/a"


def scan_project(path: Path, settings: Settings) -> dict:
    started = time.monotonic()
    report = run_scan(path, settings, scan_id=path.name)
    report["metrics"]["duration_s"] = round(time.monotonic() - started, 1)
    return report


def table(reports: list[dict]) -> str:
    lines = [
        "| Project | Components | A: alerts by presence | B: still to look at | "
        "Deprioritised | Reduction |",
        "|---|---|---|---|---|---|",
    ]
    total_a = total_b = 0
    for report in reports:
        metrics = report["metrics"]
        presence = metrics["alerts_by_presence"]
        after = metrics["alerts_after_reachability"]
        total_a += presence
        total_b += after
        lines.append(
            f"| {report['scan_id']} | {metrics['components']} | {presence} | {after} | "
            f"{presence - after} | {percentage(presence - after, presence)} |")
    lines.append(
        f"| **total** | | **{total_a}** | **{total_b}** | **{total_a - total_b}** | "
        f"**{percentage(total_a - total_b, total_a)}** |")
    return "\n".join(lines)


def detail(reports: list[dict]) -> str:
    lines = [
        "| Project | Reachable | Potentially used | Not demonstrated | Unknown | "
        "Status | Time |",
        "|---|---|---|---|---|---|---|",
    ]
    for report in reports:
        counts = report["metrics"]["reachability"]
        lines.append(
            f"| {report['scan_id']} | {counts['REACHABLE']} | {counts['POTENTIALLY_USED']} | "
            f"{counts['NOT_DEMONSTRATED']} | {counts['UNKNOWN']} | {report['status']} | "
            f"{report['metrics'].get('duration_s', '-')} s |")
    return "\n".join(lines)


def dependency_split(reports: list[dict]) -> str:
    """Directes contre transitives : le coeur de la question de recherche.

    Un projet decrit par un `requirements.txt` n'expose aucun graphe. La colonne
    "graph" le dit explicitement, pour qu'un zero transitive se lise comme une absence
    de donnees et non comme un resultat.
    """
    lines = [
        "| Project | Graph | Direct comp. | Transitive comp. | Max depth | "
        "Direct alerts | Transitive alerts | Direct still to look at | "
        "Transitive still to look at |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    totals = {"DIRECT": [0, 0], "TRANSITIVE": [0, 0]}
    for report in reports:
        split = report["metrics"].get("by_dependency_type")
        if not split:
            continue
        direct, transitive = split["DIRECT"], split["TRANSITIVE"]
        for family, entry in (("DIRECT", direct), ("TRANSITIVE", transitive)):
            totals[family][0] += entry["alerts"]
            totals[family][1] += entry["still_to_examine"]
        depth = transitive["max_depth"]
        lines.append(
            f"| {report['scan_id']} | "
            f"{'yes' if report['metrics'].get('dependency_graph_observed') else '**no**'} | "
            f"{direct['components']} | {transitive['components']} | "
            f"{depth if depth is not None else '-'} | "
            f"{direct['alerts']} | {transitive['alerts']} | "
            f"{direct['still_to_examine']} | {transitive['still_to_examine']} |")
    lines.append(
        f"| **total** | | | | | **{totals['DIRECT'][0]}** | "
        f"**{totals['TRANSITIVE'][0]}** | **{totals['DIRECT'][1]}** | "
        f"**{totals['TRANSITIVE'][1]}** |")

    lines.append("")
    for family in ("DIRECT", "TRANSITIVE"):
        alerts, remaining = totals[family]
        label = "Direct" if family == "DIRECT" else "Transitive"
        lines.append(f"- **{label}**: {alerts} alerts, {remaining} still to look at, "
                     f"deprioritised {percentage(alerts - remaining, alerts)}.")
    return "\n".join(lines)


def distinct_table(reports: list[dict]) -> str:
    """Avis rapportes contre vulnerabilites distinctes.

    OSV rapporte une meme faille sous `GHSA-...` et sous `PYSEC-...`. Compter les avis
    revient donc a compter certaines failles deux fois. Les deux chiffres sont publies ;
    aucun ne remplace l'autre, et le taux de depriorisation n'en depend pas, puisqu'il
    est un rapport entre deux comptages de la meme nature.
    """
    lines = ["| Project | Advisory records | Distinct vulnerabilities | Duplicates |",
             "|---|---:|---:|---:|"]
    total_r = total_d = 0
    for report in reports:
        entry = report["metrics"].get("distinct_vulnerabilities")
        if not entry:
            continue
        total_r += entry["reported"]
        total_d += entry["distinct"]
        lines.append(f"| {report['scan_id']} | {entry['reported']} | "
                     f"{entry['distinct']} | {entry['duplicate_records']} |")
    lines.append(f"| **total** | **{total_r}** | **{total_d}** | "
                 f"**{total_r - total_d}** |")
    if total_r:
        lines.append("")
        lines.append(f"- {percentage(total_r - total_d, total_r)} of the advisory "
                     "records describe a vulnerability already reported under another "
                     "namespace. The figure is published, not corrected away: both "
                     "counts answer different questions.")
    return "\n".join(lines)


def priorities(reports: list[dict]) -> str:
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
    lines = ["| Project | " + " | ".join(order) + " |",
             "|---|" + "---|" * len(order)]
    for report in reports:
        counts = report["metrics"]["priority"]
        lines.append(f"| {report['scan_id']} | "
                     + " | ".join(str(counts.get(name, 0)) for name in order) + " |")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run the evaluation over the corpus")
    parser.add_argument("--corpus", default=str(ROOT / "evaluation" / "corpus"))
    parser.add_argument("--output", default=str(ROOT / "evaluation" / "results"))
    parser.add_argument(
        "--from-results", action="store_true",
        help="rebuild the tables from the JSON already in --output, without scanning. "
             "Use it when only the presentation changed: re-querying OSV would move "
             "the published figures for no reason.")
    args = parser.parse_args(argv)

    corpus = Path(args.corpus)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    settings = Settings.from_env({})

    if args.from_results:
        files = sorted(f for f in output.glob("*.json"))
        if not files:
            print(f"no result found in {output}", file=sys.stderr)
            return 2
        reports = [json.loads(f.read_text(encoding="utf-8")) for f in files]
        print(f"rebuilding the tables from {len(reports)} existing result(s)")
    else:
        projects = sorted(p for p in corpus.iterdir() if p.is_dir())
        if not projects:
            print(f"no project found in {corpus}", file=sys.stderr)
            return 2

        reports = []
        for project in projects:
            print(f"scanning {project.name} ...", flush=True)
            report = scan_project(project, settings)
            (output / f"{project.name}.json").write_text(
                json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
            reports.append(report)

    summary = "\n\n".join([
        "# Evaluation results",
        "Configuration A counts every advisory affecting an installed version, which is "
        "what a presence-based scanner reports. Configuration B keeps the same "
        "advisories and separates those whose package is actually used in the analysed "
        "code from those where no usage path was demonstrated.",
        "## Alerts before and after reachability",
        table(reports),
        "## Reachability detail",
        detail(reports),
        "## Direct against transitive dependencies",
        "This is the question the project asks. A project described by a "
        "`requirements.txt` carries no dependency graph: its transitive count is an "
        "absence of data, not a result, and the Graph column says so.",
        dependency_split(reports),
        "## Advisory records against distinct vulnerabilities",
        distinct_table(reports),
        "## Risk priority after the rules",
        priorities(reports),
        "## How to read this",
        "- **Deprioritised is not dismissed.** A `NOT_DEMONSTRATED` advisory is still "
        "reported; it is ranked lower because no usage path was demonstrated in the "
        "analysed scope. Static analysis misses dynamic imports and plugins.\n"
        "- **Unknown counts as work to do**, never as a win.\n"
        "- One source only (OSV). NVD, GHSA, Grype, EPSS and KEV are not queried, so "
        "every run is `COMPLETED_PARTIAL` by the project's own rule.\n"
        "- Reachability is at **package level**: no advisory is claimed `REACHABLE`, "
        "which would require showing the vulnerable function is called.",
    ])
    (output / "RESULTS.md").write_text(summary + "\n", encoding="utf-8")
    print("\n" + summary)
    print(f"\nwritten to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
