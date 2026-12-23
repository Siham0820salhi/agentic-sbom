"""Validation of Agent 5 narrative text, plus the deterministic no-LLM fallback.

Instead of rejecting every digit, the validator extracts identifiers, versions and
numbers from the text and compares each one with the typed fact sheet. French and
English number formats are understood ("1 234,5", "1,234.5", "12 %").
"""
from __future__ import annotations

import re
from typing import Optional

from agenticsbom.schemas import A5Section, FactSheet, PLACEHOLDER_RE, ReportFact

_ADVISORY_ID = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[a-z0-9]{4}){3})\b")
_NUM = re.compile(
    r"(?<![\w.,/\-])"
    r"(\d{1,3}(?:[\u00a0\u202f ]\d{3})+(?:,\d+)?|\d+(?:[.,]\d+)*)"
    r"(\s?%)?(?![\w])"
)
_NUMBER_WORDS = re.compile(
    r"\b(zéro|deux|trois|quatre|cinq|six|sept|huit|neuf|dix|onze|douze|treize|quinze|"
    r"vingt|trente|quarante|cinquante|cent|mille|million|millions)\b",
    re.IGNORECASE,
)
_FR_GROUPED = re.compile(r"^\d{1,3}(?:[\u00a0\u202f ]\d{3})+(?:,\d+)?$")
_EN_GROUPED = re.compile(r"^\d{1,3}(?:,\d{3})+(?:\.\d+)?$")


def _numeric_candidates(token: str) -> set[float]:
    """All sensible numeric readings of a token (empty for version-like tokens)."""
    out: set[float] = set()
    if re.fullmatch(r"\d+", token):
        out.add(float(token))
    elif re.fullmatch(r"\d+,\d+", token):
        out.add(float(token.replace(",", ".")))  # French decimal
        if _EN_GROUPED.match(token):
            out.add(float(token.replace(",", "")))  # also an English thousands reading
    elif re.fullmatch(r"\d+\.\d+", token):
        out.add(float(token))
    elif _FR_GROUPED.match(token):
        out.add(float(re.sub(r"[\u00a0\u202f ]", "", token).replace(",", ".")))
    elif _EN_GROUPED.match(token):
        out.add(float(token.replace(",", "")))
    return out


def check_a5_text(section: A5Section, sheet: FactSheet) -> tuple[list[str], list[str]]:
    """Returns (errors, warnings). Errors mean the text must be rejected."""
    errors: list[str] = []
    warnings: list[str] = []
    facts = sheet.by_id()
    for ph in PLACEHOLDER_RE.findall(section.text_fr):
        if ph not in facts:
            errors.append(f"unknown placeholder: {{{{{ph}}}}}")
    text = PLACEHOLDER_RE.sub(" ", section.text_fr)

    known_ids = {str(f.value) for f in facts.values() if f.value_type == "ADVISORY_ID"}
    for adv in _ADVISORY_ID.findall(text):
        if adv not in known_ids:
            errors.append(f"advisory id not in fact sheet: {adv}")
    text = _ADVISORY_ID.sub(" ", text)

    versions = {str(f.value) for f in facts.values() if f.value_type == "VERSION"}
    numeric: list[ReportFact] = [
        f for f in facts.values() if f.value_type in ("COUNT", "NUMBER", "PERCENT")
    ]
    for m in _NUM.finditer(text):
        token, percent = m.group(1), bool(m.group(2))
        if not percent and token in versions:
            continue
        candidates = _numeric_candidates(token)
        matched = False
        for f in numeric:
            if any(abs(float(f.value) - c) < 1e-9 for c in candidates):
                if percent and f.value_type != "PERCENT":
                    continue  # unit mismatch: text says %, fact is not a percentage
                matched = True
                break
        if not matched:
            errors.append(f"number or version not supported by the fact sheet: {m.group(0).strip()!r}")

    for w in _NUMBER_WORDS.findall(text):
        warnings.append(f"spelled-out number not verifiable: {w!r}")
    return errors, warnings


def format_fact(fact: ReportFact) -> str:
    v = fact.value
    if fact.value_type == "COUNT":
        return f"{int(v):,}".replace(",", "\u00a0")
    if fact.value_type in ("NUMBER", "PERCENT"):
        s = f"{float(v):,.2f}".rstrip("0").rstrip(".")
        s = s.replace(",", "\u00a0").replace(".", ",")
        return f"{s}\u00a0%" if fact.value_type == "PERCENT" else s
    return str(v)


def render_text(text_fr: str, sheet: FactSheet) -> str:
    """Replace {{fact_id}} placeholders by values computed by code (French formatting)."""
    facts = sheet.by_id()
    return PLACEHOLDER_RE.sub(lambda m: format_fact(facts[m.group(1)]), text_fr)


# ----------------------------------------------------------------- no-LLM mode
_TEMPLATES: dict[str, tuple[list[str], str]] = {
    "executive_summary": (
        [
            "n_components",
            "n_vulns",
            "n_reachable",
            "n_potentially_used",
            "n_unknown",
            "sbom_status",
        ],
        "L'analyse porte sur {{n_components}} composants. "
        "{{n_vulns}} vulnérabilités affectant les versions analysées ont été détectées. "
        "{{n_reachable}} atteignabilités sont démontrées, "
        "{{n_potentially_used}} composants sont potentiellement utilisés "
        "et {{n_unknown}} situations restent inconnues. "
        "Statut de qualité du SBOM : {{sbom_status}}. "
        "L'absence de chemin démontré ne signifie pas l'absence de risque.",
    ),

    "methodology": (
        [],
        "L'analyse suit une approche déterministe organisée en cinq étapes : "
        "construction de l'inventaire logiciel, interrogation et consolidation "
        "des sources de vulnérabilités, analyse de l'atteignabilité au niveau "
        "des packages, évaluation des priorités et préparation des recommandations. "
        "Les résultats dépendent du périmètre effectivement analysé et des sources "
        "disponibles. Aucune décision de sécurité n'est déléguée à un LLM.",
    ),

    "sbom_quality": (
        ["sbom_status", "n_components", "n_unknown_versions"],
        "Le SBOM contient {{n_components}} composants. "
        "Son statut de qualité est {{sbom_status}}. "
        "{{n_unknown_versions}} versions ne sont pas déterminées. "
        "Un SBOM incomplet peut limiter la détection des vulnérabilités "
        "et la précision de leur analyse.",
    ),

    "sources_and_provenance": (
        [
            "n_sources_queried",
            "n_sources_skipped",
            "sources_queried",
            "sources_skipped",
        ],
        "{{n_sources_queried}} sources ont été interrogées : {{sources_queried}}. "
        "{{n_sources_skipped}} sources ont été ignorées : {{sources_skipped}}. "
        "Une source ignorée, indisponible ou partiellement interrogée ne constitue "
        "pas une confirmation d'absence de vulnérabilité. Les résultats provenant "
        "de bases différentes peuvent se recouvrir et ne représentent pas "
        "nécessairement des confirmations indépendantes.",
    ),

    "reachability": (
        [
            "n_reachable",
            "n_potentially_used",
            "n_not_demonstrated",
            "n_unknown",
        ],
        "L'analyse a identifié {{n_reachable}} atteignabilités démontrées, "
        "{{n_potentially_used}} composants potentiellement utilisés, "
        "{{n_not_demonstrated}} composants sans chemin d'utilisation démontré "
        "et {{n_unknown}} situations d'atteignabilité inconnue. "
        "L'analyse actuelle est limitée au niveau package. "
        "Un import ne constitue pas une preuve d'appel d'une fonction vulnérable.",
    ),

    "risk_priorities": (
        [
            "n_priority_critical",
            "n_priority_high",
            "n_priority_medium",
            "n_priority_low",
            "n_priority_unknown",
        ],
        "La répartition des recommandations par priorité est la suivante : "
        "{{n_priority_critical}} CRITICAL, "
        "{{n_priority_high}} HIGH, "
        "{{n_priority_medium}} MEDIUM, "
        "{{n_priority_low}} LOW et "
        "{{n_priority_unknown}} UNKNOWN. "
        "Ces priorités sont calculées par des règles déterministes. "
        "Elles constituent une aide à la décision et non une preuve d'exploitation réelle.",
    ),


    "remediation": (
        [
            "n_remediation_items",
            "n_fixes_verified",
            "n_human_review",
        ],
        "{{n_remediation_items}} recommandations de remédiation ont été produites. "
        "{{n_fixes_verified}} corrections disposent d'une version vérifiée. "
        "{{n_human_review}} éléments nécessitent une validation humaine. "
        "Les commandes proposées ne sont pas exécutées automatiquement. "
        "La résolution des contraintes et les tests restent nécessaires.",
    ),

    "limitations": (
        [],
        "Cette analyse est statique et limitée au périmètre examiné. "
        "Les bases de vulnérabilités se recouvrent : le nombre de bases ayant "
        "retourné une faille n'est pas un nombre de confirmations indépendantes. "
        "Un statut NOT_DEMONSTRATED signifie qu'aucun chemin n'a été démontré, "
        "pas que le composant est sûr. Les priorités sont des aides à la décision, "
        "pas des preuves d'exploitabilité.",
    ),
}
_INSUFFICIENT = "Données insuffisantes pour rédiger cette section : certaines valeurs ne sont pas disponibles."


def fallback_section(section_id: str, sheet: FactSheet) -> Optional[A5Section]:
    """Deterministic French text without any LLM. None if the section has no template yet."""
    if section_id not in _TEMPLATES:
        return None
    required, template = _TEMPLATES[section_id]
    facts = sheet.by_id()
    if any(r not in facts for r in required):
        return A5Section(section_id=section_id, text_fr=_INSUFFICIENT, generated_by="TEMPLATE")
    return A5Section(
        section_id=section_id, text_fr=template, fact_ids_used=required, generated_by="TEMPLATE"
    )
