"""Secret masking tests (task E0-04)."""
import logging

import pytest
from pydantic import SecretStr

from agenticsbom.config import Settings
from agenticsbom.security.secrets import (
    MIN_SECRET_LENGTH, REDACTED, SecretFilter, SecretFormatter, SecretRegistry,
    redact_patterns, safe_exception_message,
)

KEY = "sk-live-0123456789abcdef"
NVD = "nvd-aaaa-bbbb-cccc"


def record(message, *args, **kwargs):
    return logging.LogRecord("scan", logging.ERROR, "x.py", 1, message, args,
                             kwargs.get("exc_info"))


# ================================================================== registry
class TestRegistry:
    def test_known_value_is_replaced(self):
        reg = SecretRegistry([KEY])
        assert reg.redact(f"calling https://api/x?k={KEY}") == "calling https://api/x?k=" + REDACTED

    def test_value_replaced_even_inside_a_word(self):
        assert KEY not in SecretRegistry([KEY]).redact(f"prefix{KEY}suffix")

    def test_every_occurrence_is_replaced(self):
        assert SecretRegistry([KEY]).redact(f"{KEY} and {KEY}").count(REDACTED) == 2

    def test_short_value_is_not_registered(self):
        """Replacing a very short string everywhere would corrupt ordinary text."""
        reg = SecretRegistry(["abc"])
        assert len(reg) == 0 and reg.redact("abcdef") == "abcdef"

    def test_minimum_length_is_the_documented_one(self):
        assert SecretRegistry(["x" * (MIN_SECRET_LENGTH - 1)]).__len__() == 0
        assert SecretRegistry(["x" * MIN_SECRET_LENGTH]).__len__() == 1

    def test_none_and_duplicates_ignored(self):
        reg = SecretRegistry([None, KEY, KEY, "   "])
        assert len(reg) == 1

    def test_secret_str_is_accepted(self):
        assert SecretRegistry([SecretStr(KEY)]).redact(KEY) == REDACTED

    def test_longest_value_replaced_first(self):
        """A key that contains another one must not be partially revealed."""
        short, long = "token-123456", "token-123456-extra-part"
        assert SecretRegistry([short, long]).redact(long) == REDACTED

    def test_from_settings_takes_both_keys(self):
        settings = Settings.from_env({"LLM_API_KEY": KEY, "NVD_API_KEY": NVD})
        reg = SecretRegistry.from_settings(settings)
        assert len(reg) == 2
        assert KEY not in reg.redact(f"{KEY} {NVD}") and NVD not in reg.redact(f"{KEY} {NVD}")

    def test_settings_without_keys_gives_an_empty_registry(self):
        assert len(SecretRegistry.from_settings(Settings.from_env({}))) == 0

    def test_none_text_becomes_empty(self):
        assert SecretRegistry().redact(None) == ""

    def test_clean_text_is_untouched(self):
        text = "OSV returned 2 advisories for pkg:pypi/pyyaml@5.3"
        assert SecretRegistry([KEY]).redact(text) == text


# ================================================================== patterns
class TestPatterns:
    @pytest.mark.parametrize("line", [
        "Authorization: Bearer abcdef123456",
        "authorization: abcdef123456",
        "Authorization=Basic Zm9vOmJhcg==",
    ])
    def test_authorization_header_redacted(self, line):
        out = redact_patterns(line)
        assert REDACTED in out and "abcdef123456" not in out and "Zm9vOmJhcg" not in out

    def test_authorization_scheme_is_kept_for_debugging(self):
        assert "Bearer" in redact_patterns("Authorization: Bearer abcdef123456")

    @pytest.mark.parametrize("line", [
        "api_key=abcdef123456",
        "apiKey: abcdef123456",
        '{"api-key": "abcdef123456"}',
        "access_token = abcdef123456",
        "password: abcdef123456",
        "client_secret=abcdef123456",
    ])
    def test_named_secret_redacted(self, line):
        assert "abcdef123456" not in redact_patterns(line)

    def test_name_is_kept_so_the_log_stays_readable(self):
        assert redact_patterns("api_key=abcdef123456").startswith("api_key=")

    @pytest.mark.parametrize("url", [
        "https://services.nvd.nist.gov/rest/json?apiKey=abcdef123456",
        "https://api/x?token=abcdef123456&page=2",
        "https://api/x?a=1&key=abcdef123456",
    ])
    def test_url_parameter_redacted(self, url):
        assert "abcdef123456" not in redact_patterns(url)

    def test_other_url_parameters_are_kept(self):
        out = redact_patterns("https://api/x?token=abcdef123456&page=2")
        assert "page=2" in out

    @pytest.mark.parametrize("text", [
        "the key to the fix is version 5.4",
        "GHSA-8q59-q68h-6hv4 affects pyyaml",
        "token ring network",
    ])
    def test_ordinary_text_is_not_redacted(self, text):
        assert redact_patterns(text) == text

    def test_unknown_key_shape_is_caught_without_registration(self):
        """Covers a key the project was never told about."""
        assert "zzz999888" not in redact_patterns("x-api-key: zzz999888")


# ================================================================ exceptions
class TestExceptionMessage:
    def test_message_is_redacted(self):
        exc = ConnectionError(f"failed to call https://api/x?apiKey={KEY}")
        assert KEY not in safe_exception_message(exc, SecretRegistry([KEY]))

    def test_pattern_applies_without_a_registry(self):
        exc = ConnectionError("401 for Authorization: Bearer abcdef123456")
        assert "abcdef123456" not in safe_exception_message(exc)

    def test_message_is_bounded(self):
        assert len(safe_exception_message(ValueError("x" * 1000), max_length=50)) == 50

    def test_empty_message_falls_back_to_the_class_name(self):
        assert safe_exception_message(TimeoutError()) == "TimeoutError"

    def test_result_fits_the_node_error_contract(self):
        from agenticsbom.runtime.contracts import ErrorCategory, NodeError
        from datetime import datetime, timezone
        exc = ConnectionError(f"https://api/x?apiKey={KEY}")
        err = NodeError(
            node="a2_query_source", category=ErrorCategory.TRANSIENT,
            message=safe_exception_message(exc, SecretRegistry([KEY])),
            exception_type=type(exc).__name__,
            occurred_at=datetime(2026, 12, 11, tzinfo=timezone.utc),
        )
        assert KEY not in err.message and err.exception_type == "ConnectionError"


# =================================================================== logging
class TestLogging:
    def test_filter_redacts_the_message(self):
        rec = record(f"calling api with {KEY}")
        SecretFilter(SecretRegistry([KEY])).filter(rec)
        assert KEY not in rec.getMessage()

    def test_filter_redacts_a_formatted_argument(self):
        """A secret passed as %s must not slip through."""
        rec = record("calling api with %s", KEY)
        SecretFilter(SecretRegistry([KEY])).filter(rec)
        assert KEY not in rec.getMessage()

    def test_filter_keeps_the_record(self):
        assert SecretFilter().filter(record("hello")) is True

    def test_filter_without_registry_still_applies_patterns(self):
        rec = record("api_key=abcdef123456")
        SecretFilter().filter(rec)
        assert "abcdef123456" not in rec.getMessage()

    def test_formatter_redacts_the_traceback(self):
        """An exception text often carries the URL, so the whole line is redacted."""
        try:
            raise ConnectionError(f"https://api/x?apiKey={KEY}")
        except ConnectionError:
            import sys
            rec = record("request failed", exc_info=sys.exc_info())
        formatted = SecretFormatter("%(message)s", registry=SecretRegistry([KEY])).format(rec)
        assert KEY not in formatted and "ConnectionError" in formatted

    def test_formatter_keeps_the_message(self):
        formatted = SecretFormatter("%(message)s").format(record("scan started"))
        assert formatted == "scan started"
