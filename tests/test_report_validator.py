"""Agent 5: numbers come from code. The validator compares what the text says with typed facts."""
import pytest
from pydantic import ValidationError

from agenticsbom.schemas import A5Section, FactSheet, ReportFact
from agenticsbom.services.report_validator import (
    check_a5_text, fallback_section, format_fact, render_text,
)


def fact(fid, vtype, value, unit=None):
    return ReportFact(fact_id=fid, label=fid, value_type=vtype, value=value, unit=unit, source_ref="test")


def sheet(**drop):
    facts = [
        fact("n_vulns", "COUNT", 12),
        fact("n_reachable", "COUNT", 3),
        fact("n_potentially_used", "COUNT", 5),
        fact("n_not_demonstrated", "COUNT", 2),
        fact("n_components", "COUNT", 1234),
        fact("n_unknown", "COUNT", 4),
        fact("n_unknown_versions", "COUNT", 0),
        fact("sbom_status", "STATUS", "PARTIAL"),
        fact("cvss_max", "NUMBER", 9.8),
        fact("pct_reachable", "PERCENT", 25),
        fact("avg_time", "NUMBER", 1234.5),
        fact("fix_version", "VERSION", "5.4.1"),
        fact("top_cve", "ADVISORY_ID", "CVE-2020-14343"),
        fact("n_sources_queried", "COUNT", 1),
        fact("n_sources_skipped", "COUNT", 2),
        fact("sources_queried", "TEXT", "OSV"),
        fact("sources_skipped", "TEXT", "NVD, GHSA"),
        fact("n_priority_critical", "COUNT", 1),
        fact("n_priority_high", "COUNT", 2),
        fact("n_priority_medium", "COUNT", 3),
        fact("n_priority_low", "COUNT", 4),
        fact("n_priority_unknown", "COUNT", 0),
        fact("n_remediation_items", "COUNT", 10),
        fact("n_fixes_verified", "COUNT", 6),
        fact("n_human_review", "COUNT", 8),
    ]

    return FactSheet(facts=[f for f in facts if f.fact_id not in drop])


def section(text, used=()):
    return A5Section(section_id="t", text_fr=text, fact_ids_used=list(used))


def errors(text, used=(), s=None):
    return check_a5_text(section(text, used), s or sheet())[0]


class TestStructure:
    def test_fact_ids_used_must_equal_the_placeholders(self):
        with pytest.raises(ValidationError, match="exactly the placeholders"):
            section("{{n_vulns}} failles.", used=["n_reachable"])
        with pytest.raises(ValidationError, match="exactly the placeholders"):
            section("Aucune valeur ici.", used=["n_vulns"])

    def test_duplicate_fact_ids_rejected(self):
        with pytest.raises(ValidationError, match="duplicate fact_ids_used"):
            section("{{n_vulns}} {{n_vulns}}", used=["n_vulns", "n_vulns"])

    def test_numeric_facts_need_numeric_values(self):
        with pytest.raises(ValidationError, match="numeric value"):
            fact("x", "COUNT", "twelve")

    def test_count_cannot_be_negative_or_fractional(self):
        with pytest.raises(ValidationError, match="non-negative integer"):
            fact("x", "COUNT", -1)
        with pytest.raises(ValidationError, match="non-negative integer"):
            fact("x", "COUNT", 1.5)

    def test_advisory_fact_must_look_like_an_identifier(self):
        with pytest.raises(ValidationError, match="CVE or GHSA"):
            fact("x", "ADVISORY_ID", "not-an-id")

    def test_duplicate_fact_ids_in_the_sheet_rejected(self):
        with pytest.raises(ValidationError, match="duplicate fact_id"):
            FactSheet(facts=[fact("a", "COUNT", 1), fact("a", "COUNT", 2)])


class TestFactChecks:
    def test_unknown_placeholder_is_an_error(self):
        errs = errors("Il y a {{n_invented}} failles.", used=["n_invented"])
        assert any("unknown placeholder" in e for e in errs)

    def test_unknown_cve_is_an_error(self):
        assert any("advisory id" in e for e in errors("Voir CVE-2099-9999."))

    def test_known_cve_is_accepted(self):
        assert errors("Voir CVE-2020-14343.") == []

    def test_number_not_provided_is_an_error(self):
        assert any("not supported" in e for e in errors("Nous avons trouvé 17 failles."))

    def test_number_present_in_the_facts_is_accepted(self):
        assert errors("Nous avons trouvé 12 failles.") == []

    def test_unverified_version_is_an_error(self):
        assert any("not supported" in e for e in errors("Mettre à jour vers 9.9.9."))

    def test_verified_version_is_accepted(self):
        assert errors("Mettre à jour vers 5.4.1.") == []

    @pytest.mark.parametrize("text", [
        "Le temps moyen est de 1 234,5 secondes.",      # French decimal with space
        "Le temps moyen est de 1\u00a0234,5 secondes.",  # non-breaking space
        "Le temps moyen est de 1,234.5 secondes.",      # English format
        "Le score maximal est 9,8.",
        "Le score maximal est 9.8.",
        "Soit 25 % des dépendances.",
        "Soit 25% des dépendances.",
        "Le SBOM contient 1 234 composants.",
    ])
    def test_french_and_english_formats_are_understood(self, text):
        assert errors(text) == []

    def test_percent_sign_requires_a_percent_fact(self):
        # 12 exists, but as a COUNT, not as a percentage
        assert any("not supported" in e for e in errors("Soit 12 % des failles."))

    def test_digits_inside_names_do_not_cause_false_rejections(self):
        assert errors("Le paquet log4j-core tourne sous python3.11 avec pydantic.") == []

    def test_spelled_out_numbers_are_warned_not_rejected(self):
        errs, warns = check_a5_text(section("Les deux sources divergent."), sheet())
        assert errs == [] and warns

    def test_a_report_using_only_known_facts_passes(self):
        text = ("Sur {{n_components}} composants, {{n_vulns}} vulnérabilités ont été détectées "
                "(par exemple CVE-2020-14343). La version corrigée est 5.4.1, le score maximal est "
                "9,8 et 25 % des dépendances sont concernées.")
        errs, _ = check_a5_text(section(text, ["n_components", "n_vulns"]), sheet())
        assert errs == []


class TestRendering:
    def test_placeholders_are_replaced_by_french_formatted_values(self):
        s = sheet()
        out = render_text("{{n_components}} | {{avg_time}} | {{pct_reachable}} | {{sbom_status}}", s)
        assert out == "1\u00a0234 | 1\u00a0234,5 | 25\u00a0% | PARTIAL"

    def test_integers_and_zero(self):
        assert format_fact(fact("n", "COUNT", 0)) == "0"
        assert format_fact(fact("n", "NUMBER", 10.0)) == "10"


class TestNoLlmMode:
    def test_executive_summary_is_generated_without_any_llm(self):
        sec = fallback_section("executive_summary", sheet())
        assert sec is not None and sec.generated_by == "TEMPLATE"
        assert check_a5_text(sec, sheet())[0] == []
        rendered = render_text(sec.text_fr, sheet())
        assert "1\u00a0234 composants" in rendered and "PARTIAL" in rendered

    def test_the_template_keeps_the_mandatory_caveat(self):
        sec = fallback_section("executive_summary", sheet())
        assert "ne signifie pas l'absence de risque" in sec.text_fr

    def test_limitations_need_no_fact_and_pass_validation(self):
        sec = fallback_section("limitations", FactSheet(facts=[]))
        assert sec is not None and check_a5_text(sec, FactSheet(facts=[]))[0] == []
        assert "confirmations indépendantes" in sec.text_fr

    def test_missing_facts_produce_an_honest_insufficient_data_text(self):
        incomplete = sheet(n_reachable=True)  # drops the required fact "n_reachable"
        assert "n_reachable" not in incomplete.by_id()
        sec = fallback_section("executive_summary", incomplete)
        assert sec is not None and "insuffisantes" in sec.text_fr and sec.fact_ids_used == []
        assert check_a5_text(sec, incomplete)[0] == []

    def test_remediation_template_is_generated_without_any_llm(self):
        sec = fallback_section("remediation", sheet())

        assert sec is not None
        assert sec.generated_by == "TEMPLATE"
        assert "ne sont pas exécutées automatiquement" in sec.text_fr
        assert check_a5_text(sec, sheet())[0] == []
