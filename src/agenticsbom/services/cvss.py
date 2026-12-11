"""CVSS base score computed from a vector (decision D4).

OSV gives severity as a **vector with no numeric score**, and the `CVSSScore` contract
requires a number. So the score is computed here, from the published v3.0 / v3.1 base
formula, with no extra dependency.

Two rules:

- the **version is read from the vector prefix**, never from the `type` field of OSV,
  which says `CVSS_V3` without telling 3.0 from 3.1 apart;
- **CVSS 4.0 returns None**: its formula is a lookup table, not an equation, and an
  approximation would be an invented score. A v4 vector is kept as data, without a
  number, rather than guessed.
"""
from __future__ import annotations

import math
import re
from typing import Optional

_PREFIX = re.compile(r"^CVSS:(\d\.\d)/")

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}

SUPPORTED_VERSIONS = ("3.0", "3.1")


def _round_up(value: float, version: str) -> float:
    """v3.1 defines rounding on integers to avoid floating point surprises."""
    if version == "3.1":
        integer = int(round(value * 100000))
        if integer % 10000 == 0:
            return integer / 100000.0
        return (math.floor(integer / 10000) + 1) / 10.0
    return math.ceil(value * 10) / 10.0


def parse_vector(vector: str) -> Optional[dict[str, str]]:
    """The metrics of a vector, or None if it is not a CVSS v3 vector we can read."""
    match = _PREFIX.match(vector or "")
    if not match or match.group(1) not in SUPPORTED_VERSIONS:
        return None
    metrics: dict[str, str] = {"__version__": match.group(1)}
    for part in vector.split("/")[1:]:
        if ":" not in part:
            return None
        key, _, value = part.partition(":")
        metrics[key] = value
    required = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    if any(key not in metrics for key in required):
        return None
    return metrics


def from_vector(vector: str) -> Optional[tuple[float, str]]:
    """`(score, version)`, or None when the vector cannot be scored here.

    None is returned for CVSS 4.0 and for anything malformed: the caller keeps the
    vector as evidence and simply has no number, which is honest.
    """
    metrics = parse_vector(vector)
    if metrics is None:
        return None
    version = metrics["__version__"]
    changed = metrics["S"] == "C"

    try:
        exploitability = (
            8.22
            * _AV[metrics["AV"]]
            * _AC[metrics["AC"]]
            * (_PR_CHANGED if changed else _PR_UNCHANGED)[metrics["PR"]]
            * _UI[metrics["UI"]]
        )
        iss = 1.0 - (
            (1.0 - _CIA[metrics["C"]])
            * (1.0 - _CIA[metrics["I"]])
            * (1.0 - _CIA[metrics["A"]])
        )
    except KeyError:
        return None

    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    if impact <= 0:
        return 0.0, version

    raw = min((1.08 * (impact + exploitability)) if changed else (impact + exploitability), 10.0)
    return _round_up(raw, version), version


def severity_label(score: Optional[float]) -> str:
    """The usual bands. `UNRATED` when there is no score: never a default of LOW."""
    if score is None:
        return "UNRATED"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def worst(scores) -> Optional[float]:
    """Highest score among the ones we could compute. None if there is none."""
    values = [s.score for s in scores if getattr(s, "score", None) is not None]
    return max(values) if values else None


__all__ = ["SUPPORTED_VERSIONS", "parse_vector", "from_vector", "severity_label", "worst"]
