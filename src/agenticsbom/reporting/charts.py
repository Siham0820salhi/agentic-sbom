"""Figures drawn as inline SVG, without any plotting library.

A dependency added for four bar charts would have to be pinned, tested on Windows and
justified. SVG is text, embeds directly in HTML, prints cleanly to PDF and stays
readable in black and white.

Two rules of the project apply to every figure:

- **no green in a security chart**: green reads as "safe", and nothing here is safe;
- **every bar carries its value and its label in text**, so the figure is readable
  without colour at all.
"""
from __future__ import annotations

from typing import Mapping, Sequence

#: Neutral palette, deliberately without green. Dark to light, by order of concern.
PALETTE = ("#7f1d1d", "#b45309", "#92400e", "#475569", "#64748b", "#94a3b8")

#: Colours for reachability states. Grey is not a claim of safety: the legend says so.
STATUS_COLOURS = {
    "REACHABLE": "#7f1d1d",
    "POTENTIALLY_USED": "#b45309",
    "UNKNOWN": "#475569",
    "NOT_DEMONSTRATED": "#94a3b8",
}

PRIORITY_COLOURS = {
    "CRITICAL": "#7f1d1d", "HIGH": "#b45309", "MEDIUM": "#92400e",
    "LOW": "#94a3b8", "UNKNOWN": "#475569",
}


def _escape(text: str) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def horizontal_bars(
    data: Sequence[tuple[str, float]],
    *,
    colours: Mapping[str, str] | None = None,
    width: int = 640,
    bar_height: int = 26,
    label_width: int = 170,
    title: str = "",
) -> str:
    """One row per entry, the value written at the end of its bar."""
    if not data:
        return '<p class="empty">Aucune donnée.</p>'
    colours = colours or {}
    top = 24 if title else 4
    height = top + len(data) * (bar_height + 8) + 8
    chart_width = width - label_width - 60
    peak = max((value for _, value in data), default=0) or 1

    parts = [f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" '
             f'aria-label="{_escape(title or "figure")}">']
    if title:
        parts.append(f'<text x="0" y="14" class="svg-title">{_escape(title)}</text>')
    for index, (label, value) in enumerate(data):
        y = top + index * (bar_height + 8)
        length = max(2, int(chart_width * value / peak))
        colour = colours.get(label, PALETTE[index % len(PALETTE)])
        parts.append(
            f'<text x="0" y="{y + bar_height - 8}" class="svg-label">{_escape(label)}</text>'
            f'<rect x="{label_width}" y="{y}" width="{length}" height="{bar_height}" '
            f'fill="{colour}" rx="3"/>'
            f'<text x="{label_width + length + 8}" y="{y + bar_height - 8}" '
            f'class="svg-value">{value:g}</text>')
    parts.append("</svg>")
    return "".join(parts)


def comparison_bars(before: int, after: int, *, width: int = 640) -> str:
    """The figure of the research question: alerts before and after reachability."""
    return horizontal_bars(
        [("Par présence du paquet", before), ("Après atteignabilité", after)],
        colours={"Par présence du paquet": "#7f1d1d",
                 "Après atteignabilité": "#b45309"},
        width=width,
        title="Alertes à examiner",
    )


def reachability_bars(counts: Mapping[str, int], *, width: int = 640) -> str:
    labels = {
        "REACHABLE": "Atteignable",
        "POTENTIALLY_USED": "Potentiellement utilisé",
        "UNKNOWN": "Inconnu",
        "NOT_DEMONSTRATED": "Non démontré",
    }
    data = [(labels[key], counts.get(key, 0)) for key in labels]
    colours = {labels[key]: colour for key, colour in STATUS_COLOURS.items()}
    return horizontal_bars(data, colours=colours, width=width,
                           title="Répartition de l'atteignabilité")


def priority_bars(counts: Mapping[str, int], *, width: int = 640) -> str:
    labels = {"CRITICAL": "Critique", "HIGH": "Élevée", "MEDIUM": "Moyenne",
              "LOW": "Faible", "UNKNOWN": "Non calculée"}
    data = [(labels[key], counts.get(key, 0)) for key in labels]
    colours = {labels[key]: colour for key, colour in PRIORITY_COLOURS.items()}
    return horizontal_bars(data, colours=colours, width=width,
                           title="Priorité de remédiation")


def severity_bars(counts: Mapping[str, int], *, width: int = 640) -> str:
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNRATED"]
    labels = {"CRITICAL": "Critique", "HIGH": "Élevée", "MEDIUM": "Moyenne",
              "LOW": "Faible", "NONE": "Nulle", "UNRATED": "Non notée"}
    data = [(labels[key], counts.get(key, 0)) for key in order if counts.get(key)]
    return horizontal_bars(data, width=width, title="Sévérité CVSS déclarée")


__all__ = ["PALETTE", "STATUS_COLOURS", "PRIORITY_COLOURS", "horizontal_bars",
           "comparison_bars", "reachability_bars", "priority_bars", "severity_bars"]
