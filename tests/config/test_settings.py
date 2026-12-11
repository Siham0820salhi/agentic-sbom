"""Configuration tests (task E0-03).

`Settings.from_env` is a pure function over a mapping, so every test here runs without
touching the real environment of the machine. Only the two `load_settings` tests use a
temporary directory and monkeypatch, and they say so.
"""
import os
from pathlib import Path
from typing import get_args

import pytest
from pydantic import SecretStr, ValidationError

from agenticsbom.config import (
    DEFAULT_RATE_LIMITS, PREFIX, ConfigError, LlmModeName, Settings, ensure_directories,
    load_settings, merge_env, parse_env_file,
)
from agenticsbom.runtime.contracts import LlmMode

SECRET = "sk-super-secret-value-123456"


def settings(**env) -> Settings:
    return Settings.from_env(env)


# =================================================================== defaults
class TestDefaults:
    def test_empty_environment_gives_the_deterministic_mode(self):
        s = settings()
        assert s.default_llm_mode == "off"
        assert s.llm_api_key is None and s.nvd_api_key is None
        assert s.offline is False

    def test_home_defaults_inside_the_repository(self):
        assert settings().home.name == "output"

    def test_home_can_be_moved_to_another_drive(self):
        s = settings(**{PREFIX + "HOME": r"D:\AgenticSBOM\output"})
        assert s.home == Path(r"D:\AgenticSBOM\output")

    def test_cache_defaults_to_local_app_data(self):
        s = settings(LOCALAPPDATA=r"C:\Users\test\AppData\Local")
        assert s.cache_dir == Path(r"C:\Users\test\AppData\Local\agenticsbom\cache")

    def test_cache_falls_back_under_home_when_no_local_app_data(self):
        s = settings(**{PREFIX + "HOME": r"C:\data"})
        assert s.cache_dir == Path(r"C:\data\cache")

    def test_relative_home_is_rejected(self):
        with pytest.raises(ValidationError, match="must be an absolute path"):
            Settings(home=Path("output"), cache_dir=Path(r"C:\cache"))

    def test_no_scan_root_allowed_by_default(self):
        """An empty allow-list means the user must state where scans may read."""
        assert settings().allowed_scan_roots == ()

    def test_scan_roots_are_separated_by_the_os_separator(self):
        raw = os.pathsep.join([r"C:\projects", r"C:\work"])
        s = settings(**{PREFIX + "ALLOWED_SCAN_ROOTS": raw})
        assert s.allowed_scan_roots == (Path(r"C:\projects"), Path(r"C:\work"))

    def test_blank_entries_in_scan_roots_are_ignored(self):
        raw = os.pathsep.join([r"C:\projects", "", "  "])
        assert len(settings(**{PREFIX + "ALLOWED_SCAN_ROOTS": raw}).allowed_scan_roots) == 1


# ==================================================================== secrets
class TestSecrets:
    def test_key_is_wrapped_in_a_secret(self):
        s = settings(LLM_API_KEY=SECRET)
        assert isinstance(s.llm_api_key, SecretStr)
        assert s.llm_api_key.get_secret_value() == SECRET

    def test_repr_never_shows_the_value(self):
        s = settings(LLM_API_KEY=SECRET, NVD_API_KEY="nvd-abcdef")
        assert SECRET not in repr(s) and "nvd-abcdef" not in repr(s)

    def test_str_never_shows_the_value(self):
        assert SECRET not in str(settings(LLM_API_KEY=SECRET))

    def test_json_dump_never_shows_the_value(self):
        s = settings(LLM_API_KEY=SECRET)
        assert SECRET not in s.model_dump_json()

    def test_describe_never_shows_the_value(self):
        s = settings(LLM_API_KEY=SECRET, NVD_API_KEY="nvd-abcdef")
        described = str(s.describe())
        assert SECRET not in described and "nvd-abcdef" not in described

    def test_describe_says_configured_or_not(self):
        with_key = settings(NVD_API_KEY="nvd-abcdef").describe()
        without = settings().describe()
        assert with_key["nvd_api_key"] == "configured"
        assert without["nvd_api_key"] == "not configured"

    def test_empty_key_is_not_configured(self):
        """`LLM_API_KEY=` in a .env file must not count as a configured key."""
        assert settings(LLM_API_KEY="").llm_api_key is None
        assert settings(LLM_API_KEY="   ").has_llm_key is False

    def test_provider_and_model_are_optional(self):
        s = settings(LLM_PROVIDER="ollama", LLM_MODEL="qwen2.5")
        assert (s.llm_provider, s.llm_model) == ("ollama", "qwen2.5")
        assert settings().describe()["llm_provider"] == "not set"


# =================================================================== llm mode
class TestLlmMode:
    @pytest.mark.parametrize("value", ["off", "cloud", "local", "OFF", " Local "])
    def test_accepted_modes(self, value):
        assert settings(LLM_MODE=value).default_llm_mode == value.strip().lower()

    def test_unknown_mode_names_the_variable(self):
        with pytest.raises(ConfigError, match="LLM_MODE"):
            settings(LLM_MODE="gpt")

    def test_modes_match_the_runtime_enum(self):
        """Guard against drift: config cannot import runtime, so a test links them."""
        assert set(get_args(LlmModeName)) == {m.value for m in LlmMode}


# ===================================================================== limits
class TestLimits:
    def test_defaults(self):
        s = settings()
        assert s.http_timeout_s == 20.0 and s.http_max_retries == 3
        assert s.max_concurrency == 4

    def test_override(self):
        s = settings(**{PREFIX + "HTTP_TIMEOUT_S": "5.5", PREFIX + "MAX_CONCURRENCY": "8"})
        assert s.http_timeout_s == 5.5 and s.max_concurrency == 8

    def test_non_numeric_value_names_the_variable(self):
        with pytest.raises(ConfigError, match="HTTP_TIMEOUT_S"):
            settings(**{PREFIX + "HTTP_TIMEOUT_S": "abc"})

    def test_empty_value_falls_back_to_the_default(self):
        assert settings(**{PREFIX + "HTTP_TIMEOUT_S": ""}).http_timeout_s == 20.0

    @pytest.mark.parametrize("field, value", [
        ("http_timeout_s", 0), ("http_timeout_s", 601), ("max_concurrency", 0),
        ("max_concurrency", 33), ("http_max_retries", 11), ("max_upload_bytes", 0),
    ])
    def test_out_of_bounds_rejected(self, field, value):
        with pytest.raises(ValidationError):
            Settings(home=Path(r"C:\h"), cache_dir=Path(r"C:\c"), **{field: value})

    @pytest.mark.parametrize("raw, expected", [
        ("1", True), ("true", True), ("YES", True), ("on", True),
        ("0", False), ("false", False), ("no", False), ("", False),
    ])
    def test_offline_flag(self, raw, expected):
        assert settings(**{PREFIX + "OFFLINE": raw}).offline is expected

    def test_invalid_flag_names_the_variable(self):
        with pytest.raises(ConfigError, match="OFFLINE"):
            settings(**{PREFIX + "OFFLINE": "maybe"})


# ================================================================ rate limits
class TestRateLimits:
    def test_defaults_cover_every_known_source(self):
        assert settings().rate_limits == DEFAULT_RATE_LIMITS

    def test_override_touches_only_the_named_sources(self):
        s = settings(**{PREFIX + "RATE_LIMITS": "OSV=10,NVD=0.2"})
        assert s.rate_limit("OSV") == 10.0 and s.rate_limit("NVD") == 0.2
        assert s.rate_limit("GHSA") == DEFAULT_RATE_LIMITS["GHSA"]

    def test_lookup_is_case_insensitive(self):
        assert settings().rate_limit("osv") == DEFAULT_RATE_LIMITS["OSV"]

    def test_unknown_source_rejected(self):
        with pytest.raises(ConfigError, match="unknown source"):
            settings(**{PREFIX + "RATE_LIMITS": "TWITTER=5"})

    def test_non_numeric_rate_rejected(self):
        with pytest.raises(ConfigError, match="rate must be a number"):
            settings(**{PREFIX + "RATE_LIMITS": "OSV=fast"})

    def test_zero_rate_rejected(self):
        with pytest.raises(ConfigError, match="greater than zero"):
            settings(**{PREFIX + "RATE_LIMITS": "OSV=0"})

    def test_unknown_source_has_no_invented_limit(self):
        assert settings().rate_limit("SOMETHING") is None


# ============================================================== derived paths
class TestPaths:
    def test_database_and_checkpoints_are_separate_files(self):
        s = settings(**{PREFIX + "HOME": r"C:\data"})
        assert s.db_path == Path(r"C:\data\app.db")
        assert s.checkpoints_path == Path(r"C:\data\checkpoints.db")
        assert s.db_path != s.checkpoints_path

    def test_scan_directory(self):
        s = settings(**{PREFIX + "HOME": r"C:\data"})
        assert s.scan_dir("s-0042") == Path(r"C:\data\scans\s-0042")

    @pytest.mark.parametrize("bad", ["", "..", ".", "a/b", "a\\b"])
    def test_scan_id_cannot_escape_the_scans_directory(self, bad):
        with pytest.raises(ConfigError, match="invalid scan_id"):
            settings(**{PREFIX + "HOME": r"C:\data"}).scan_dir(bad)


# ============================================================== immutability
class TestImmutability:
    def test_settings_cannot_be_modified(self):
        with pytest.raises(ValidationError):
            settings().http_timeout_s = 1.0

    def test_unknown_setting_rejected(self):
        with pytest.raises(ValidationError):
            Settings(home=Path(r"C:\h"), cache_dir=Path(r"C:\c"), secret_backdoor="x")


# ============================================================== .env parsing
class TestEnvFile:
    def test_simple_pairs(self):
        assert parse_env_file("A=1\nB=two") == {"A": "1", "B": "two"}

    def test_comments_and_blank_lines_ignored(self):
        assert parse_env_file("# note\n\n  \nA=1\n") == {"A": "1"}

    def test_quotes_are_removed(self):
        assert parse_env_file("A=\"hello world\"\nB='x'") == {"A": "hello world", "B": "x"}

    def test_export_prefix_tolerated(self):
        assert parse_env_file("export A=1") == {"A": "1"}

    def test_value_may_contain_an_equals_sign(self):
        assert parse_env_file("TOKEN=abc=def") == {"TOKEN": "abc=def"}

    def test_line_without_equals_ignored(self):
        assert parse_env_file("not a pair\nA=1") == {"A": "1"}

    def test_empty_value_is_kept_as_empty(self):
        assert parse_env_file("LLM_API_KEY=") == {"LLM_API_KEY": ""}

    def test_real_environment_wins_over_the_file(self):
        merged = merge_env({"LLM_MODE": "cloud"}, {"LLM_MODE": "off"})
        assert merged["LLM_MODE"] == "off"


# ========================================================= load and side effects
class TestLoadAndSideEffects:
    def test_building_settings_creates_nothing_on_disk(self, tmp_path):
        target = tmp_path / "does-not-exist"
        s = settings(**{PREFIX + "HOME": str(target)})
        assert s.home == target.resolve() and not target.exists()

    def test_ensure_directories_creates_them(self, tmp_path):
        s = settings(**{PREFIX + "HOME": str(tmp_path / "out"),
                        PREFIX + "CACHE_DIR": str(tmp_path / "cache")})
        ensure_directories(s)
        assert s.home.is_dir() and s.scans_dir.is_dir() and s.cache_dir.is_dir()

    def test_env_file_with_a_bom_is_read(self, tmp_path, monkeypatch):
        """PowerShell writes UTF-8 with a BOM; reading it must not fail."""
        env_file = tmp_path / ".env"
        env_file.write_text("LLM_MODE=local\n", encoding="utf-8-sig")
        monkeypatch.delenv("LLM_MODE", raising=False)
        assert load_settings(env_file).default_llm_mode == "local"

    def test_process_environment_overrides_the_file(self, tmp_path, monkeypatch):
        env_file = tmp_path / ".env"
        env_file.write_text("LLM_MODE=local\n", encoding="utf-8")
        monkeypatch.setenv("LLM_MODE", "off")
        assert load_settings(env_file).default_llm_mode == "off"

    def test_missing_env_file_is_not_an_error(self, tmp_path, monkeypatch):
        monkeypatch.delenv("LLM_MODE", raising=False)
        assert load_settings(tmp_path / "absent.env").default_llm_mode == "off"
