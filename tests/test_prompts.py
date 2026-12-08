"""Prompt <-> schema coherence. This does NOT test any LLM behaviour: it proves that the
documented output formats and examples are accepted by the real Pydantic contracts."""
import json
import re
from importlib import resources

import pytest

from agenticsbom.schemas import (
    A1Decision, A2Reconciliation, A3SymbolProposals, A4Choice, A5Section, FactSheet,
    ReportFact, check_a3_quotes,
)
from agenticsbom.services.report_validator import check_a5_text

PROMPTS = {
    "a1_sbom_strategy.md": A1Decision,
    "a2_source_reconciliation.md": A2Reconciliation,
    "a3_symbol_hypotheses.md": A3SymbolProposals,
    "a4_remediation_strategy.md": A4Choice,
    "a5_report_narrator.md": A5Section,
}
SECTIONS = [
    "# ROLE", "# OBJECTIVE", "# PROJECT CONTEXT", "# INPUT", "# TOOLS", "# PROCESS",
    "# DECISION RULES", "# ERROR SITUATIONS", "# LIMITS AND PROHIBITIONS", "# OUTPUT",
    "# EXAMPLE", "# VALIDATION CRITERIA",
]
SERVER_SET_FIELDS = {"a5_report_narrator.md": {"generated_by"}}  # set by the orchestrator


def load(name: str) -> str:
    return (resources.files("agenticsbom") / "prompts" / name).read_text(encoding="utf-8")


def output_template(text: str) -> dict:
    return json.loads(re.search(r"# OUTPUT[^\n]*\n(\{.*\})", text).group(1))


def example_output(text: str) -> dict:
    return json.loads(re.search(r"^Output: (\{.*\})$", text, re.MULTILINE).group(1))


@pytest.mark.parametrize("name", PROMPTS)
def test_prompt_is_packaged_and_has_every_required_section(name):
    text = load(name)
    for heading in SECTIONS:
        assert heading in text, f"{name} lacks {heading}"


@pytest.mark.parametrize("name", PROMPTS)
def test_output_template_lists_exactly_the_schema_fields(name):
    model = PROMPTS[name]
    expected = set(model.model_fields) - SERVER_SET_FIELDS.get(name, set())
    assert set(output_template(load(name))) == expected


@pytest.mark.parametrize("name", PROMPTS)
def test_documented_example_is_accepted_by_the_schema(name):
    PROMPTS[name].model_validate(example_output(load(name)))


@pytest.mark.parametrize("name", PROMPTS)
def test_every_prompt_states_untrusted_data_and_forbids_going_outside_json(name):
    text = load(name)
    assert "untrusted" in text.lower()
    assert "outside the JSON object" in text


@pytest.mark.parametrize("name", PROMPTS)
def test_every_prompt_documents_the_no_llm_fallback(name):
    assert "LLM_MODE=off" in load(name) or "Without LLM" in load(name) or "deterministic" in load(name)


def test_a3_example_quote_is_verbatim_in_the_example_advisory():
    text = load("a3_symbol_hypotheses.md")
    advisory = re.search(r'advisory: "(.+?)"\n', text).group(1)
    out = A3SymbolProposals.model_validate(example_output(text))
    assert check_a3_quotes(out, [advisory]) == []


def test_a5_example_passes_the_fact_validator():
    section = A5Section.model_validate(example_output(load("a5_report_narrator.md")))
    sheet = FactSheet(facts=[
        ReportFact(fact_id="n_vulns", label="v", value_type="COUNT", value=12, source_ref="t"),
        ReportFact(fact_id="n_reachable", label="r", value_type="COUNT", value=3, source_ref="t"),
        ReportFact(fact_id="n_unknown", label="u", value_type="COUNT", value=4, source_ref="t"),
        ReportFact(fact_id="sbom_status", label="s", value_type="STATUS", value="PARTIAL", source_ref="t"),
    ])
    errors, _ = check_a5_text(section, sheet)
    assert errors == []


def test_a1_prompt_never_lets_the_llm_write_files():
    text = load("a1_sbom_strategy.md")
    assert "choice_id" in text and "You never write a file name" in text
    assert "chosen_file" not in text


def test_a4_prompt_uses_option_ids_not_candidate_ids():
    text = load("a4_remediation_strategy.md")
    assert "option_id" in text and "chosen_option_id" in text
    assert "chosen_candidate_id" not in text
