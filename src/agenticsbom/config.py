"""Settings: the only door between AgenticSBOM and its environment.

The architecture test enforces it: `config.py` and `tools/runner.py` are the only files
allowed to read an environment variable. Everything configurable — paths, timeouts,
rate limits, API keys — enters here once, validated, and is passed down explicitly.

Rules:
- Secrets are `SecretStr`. Their value never appears in a repr, a log, a trace, an
  export or the dashboard: `describe()` only says "configured" or "not configured".
- No rate limit or timeout is frozen in the code as permanent; each one has a default
  that can be overridden by an environment variable (step 10 section 6.1).
- `from_env()` is a pure function over a mapping, so every test runs without touching
  the real environment of the machine.
- Reading the `.env` file is done here, by hand: no extra dependency (decision D3).

Default locations (amended on 2026-12-11: the original design assumed a D: drive from
the first machine the project was built on; the repository now lives on C:):
  AGENTICSBOM_HOME       <repository>\\output
  AGENTICSBOM_CACHE_DIR  %LOCALAPPDATA%\\agenticsbom\\cache
Both are ignored by Git, and both can be moved to another drive with an environment
variable without touching the code.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal, Mapping, Optional

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

PREFIX = "AGENTICSBOM_"
ENV_FILE = ".env"

#: LLM modes. Kept as plain strings because `config` is at the bottom layer and may not
#: import `runtime`; a test checks that these values still match `runtime.LlmMode`.
LlmModeName = Literal["off", "cloud", "local"]

#: Sources whose request rate can be limited, and the default rate in requests/second.
#: Conservative starting values, to calibrate on measurements. NVD documents a much
#: lower rate for callers without an API key, hence the low default.
DEFAULT_RATE_LIMITS: dict[str, float] = {
    "OSV": 5.0, "NVD": 0.5, "GHSA": 2.0, "EPSS": 2.0, "KEV": 1.0,
}


class ConfigError(ValueError):
    """Raised when an environment variable exists but cannot be used. The message
    always names the variable, so the user can fix it without reading the code."""


def _repo_root() -> Path:
    """<repo>/src/agenticsbom/config.py -> <repo>. Only a default; always overridable."""
    return Path(__file__).resolve().parents[2]


def parse_env_file(text: str) -> dict[str, str]:
    """Minimal .env reader: KEY=value, one per line, '#' comments, optional quotes.

    Deliberately not a full shell parser: no interpolation, no multi-line value. A
    variable that is already set in the real environment always wins over this file.
    """
    values: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        key, _, value = line.partition("=")
        key = key.strip()
        if not key:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


def _flag(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    lowered = raw.strip().lower()
    if lowered in ("1", "true", "yes", "on"):
        return True
    if lowered in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{name}: expected a boolean (true/false), got {raw!r}")


def _number(env: Mapping[str, str], name: str, default: float, cast) -> float:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    try:
        return cast(raw)
    except ValueError:
        raise ConfigError(f"{name}: expected a number, got {raw!r}") from None


def _path(env: Mapping[str, str], name: str, default: Path) -> Path:
    raw = env.get(name)
    return Path(raw).expanduser() if raw else default


def _secret(env: Mapping[str, str], name: str) -> Optional[SecretStr]:
    raw = (env.get(name) or "").strip()
    return SecretStr(raw) if raw else None


def _rate_limits(env: Mapping[str, str], name: str) -> dict[str, float]:
    """"OSV=5,NVD=0.5" overrides only the sources it names."""
    limits = dict(DEFAULT_RATE_LIMITS)
    raw = (env.get(name) or "").strip()
    if not raw:
        return limits
    for part in raw.split(","):
        if not part.strip():
            continue
        source, _, value = part.partition("=")
        source = source.strip().upper()
        if source not in DEFAULT_RATE_LIMITS:
            raise ConfigError(f"{name}: unknown source {source!r}")
        try:
            limits[source] = float(value)
        except ValueError:
            raise ConfigError(f"{name}: {source} rate must be a number, got {value!r}") from None
        if limits[source] <= 0:
            raise ConfigError(f"{name}: {source} rate must be greater than zero")
    return limits


class Settings(BaseModel):
    """Validated configuration of one AgenticSBOM process. Immutable once built."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    # where data goes
    home: Path
    cache_dir: Path
    allowed_scan_roots: tuple[Path, ...] = ()

    # LLM, all optional: the deterministic mode needs none of them
    default_llm_mode: LlmModeName = "off"
    llm_provider: Optional[str] = None
    llm_model: Optional[str] = None
    llm_api_key: Optional[SecretStr] = None
    nvd_api_key: Optional[SecretStr] = None

    # network limits
    http_timeout_s: float = Field(default=20.0, gt=0, le=600)
    http_max_retries: int = Field(default=3, ge=0, le=10)
    http_max_response_bytes: int = Field(default=5_000_000, gt=0)
    rate_limits: dict[str, float] = Field(default_factory=lambda: dict(DEFAULT_RATE_LIMITS))

    # run limits
    max_concurrency: int = Field(default=4, ge=1, le=32)
    max_upload_bytes: int = Field(default=2_000_000, gt=0)
    heartbeat_timeout_s: float = Field(default=60.0, gt=0)
    offline: bool = False  # True = no network call at all, for tests and demos

    @field_validator("home", "cache_dir")
    @classmethod
    def _absolute(cls, value: Path) -> Path:
        if not value.is_absolute():
            raise ValueError(f"{value} must be an absolute path")
        return value

    @field_validator("rate_limits")
    @classmethod
    def _positive_rates(cls, value: dict[str, float]) -> dict[str, float]:
        for source, rate in value.items():
            if rate <= 0:
                raise ValueError(f"rate limit for {source} must be greater than zero")
        return value

    # ------------------------------------------------------------- derived paths
    @property
    def scans_dir(self) -> Path:
        return self.home / "scans"

    @property
    def db_path(self) -> Path:
        return self.home / "app.db"

    @property
    def checkpoints_path(self) -> Path:
        """Separate file from app.db: LangGraph checkpoints have their own lifecycle."""
        return self.home / "checkpoints.db"

    def scan_dir(self, scan_id: str) -> Path:
        if not scan_id or "/" in scan_id or "\\" in scan_id or scan_id in (".", ".."):
            raise ConfigError(f"invalid scan_id for a directory name: {scan_id!r}")
        return self.scans_dir / scan_id

    def rate_limit(self, source: str) -> Optional[float]:
        """None when the source has no configured limit: the caller must not invent one."""
        return self.rate_limits.get(source.upper())

    # ------------------------------------------------------------------ secrets
    @property
    def has_llm_key(self) -> bool:
        return self.llm_api_key is not None

    @property
    def has_nvd_key(self) -> bool:
        return self.nvd_api_key is not None

    def describe(self) -> dict[str, object]:
        """Safe view for the Settings page, the audit trail and the report: it says
        whether a key is configured, never what it is."""
        return {
            "home": str(self.home),
            "cache_dir": str(self.cache_dir),
            "allowed_scan_roots": [str(p) for p in self.allowed_scan_roots],
            "default_llm_mode": self.default_llm_mode,
            "llm_provider": self.llm_provider or "not set",
            "llm_model": self.llm_model or "not set",
            "llm_api_key": "configured" if self.has_llm_key else "not configured",
            "nvd_api_key": "configured" if self.has_nvd_key else "not configured",
            "http_timeout_s": self.http_timeout_s,
            "http_max_retries": self.http_max_retries,
            "max_concurrency": self.max_concurrency,
            "rate_limits": dict(self.rate_limits),
            "offline": self.offline,
        }

    # -------------------------------------------------------------- construction
    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "Settings":
        """Build from a mapping. Pure: no file, no real environment, no directory
        created. That is what makes configuration fully testable."""
        home = _path(env, PREFIX + "HOME", _repo_root() / "output")
        local_app_data = env.get("LOCALAPPDATA")
        default_cache = (
            Path(local_app_data) / "agenticsbom" / "cache" if local_app_data
            else home / "cache"
        )
        mode = (env.get("LLM_MODE") or "off").strip().lower()
        if mode not in ("off", "cloud", "local"):
            raise ConfigError(f"LLM_MODE: expected off, cloud or local, got {mode!r}")

        roots_raw = env.get(PREFIX + "ALLOWED_SCAN_ROOTS") or ""
        roots = tuple(
            Path(part.strip()).expanduser()
            for part in roots_raw.split(os.pathsep) if part.strip()
        )

        return cls(
            home=home.resolve(),
            cache_dir=_path(env, PREFIX + "CACHE_DIR", default_cache).resolve(),
            allowed_scan_roots=roots,
            default_llm_mode=mode,
            llm_provider=(env.get("LLM_PROVIDER") or "").strip() or None,
            llm_model=(env.get("LLM_MODEL") or "").strip() or None,
            llm_api_key=_secret(env, "LLM_API_KEY"),
            nvd_api_key=_secret(env, "NVD_API_KEY"),
            http_timeout_s=_number(env, PREFIX + "HTTP_TIMEOUT_S", 20.0, float),
            http_max_retries=int(_number(env, PREFIX + "HTTP_MAX_RETRIES", 3, int)),
            http_max_response_bytes=int(
                _number(env, PREFIX + "HTTP_MAX_RESPONSE_BYTES", 5_000_000, int)),
            rate_limits=_rate_limits(env, PREFIX + "RATE_LIMITS"),
            max_concurrency=int(_number(env, PREFIX + "MAX_CONCURRENCY", 4, int)),
            max_upload_bytes=int(_number(env, PREFIX + "MAX_UPLOAD_BYTES", 2_000_000, int)),
            heartbeat_timeout_s=_number(env, PREFIX + "HEARTBEAT_TIMEOUT_S", 60.0, float),
            offline=_flag(env, PREFIX + "OFFLINE", False),
        )


def merge_env(file_values: Mapping[str, str], process_env: Mapping[str, str]) -> dict[str, str]:
    """The real environment always wins over the `.env` file."""
    merged = dict(file_values)
    merged.update(process_env)
    return merged


def load_settings(env_file: Optional[Path] = None) -> Settings:
    """Read `.env` if present, then the process environment, and build the Settings.

    This is the ONLY function in the project that touches the real environment.
    """
    path = env_file if env_file is not None else _repo_root() / ENV_FILE
    file_values: dict[str, str] = {}
    if path.is_file():
        file_values = parse_env_file(path.read_text(encoding="utf-8-sig"))
    return Settings.from_env(merge_env(file_values, os.environ))


def ensure_directories(settings: Settings) -> None:
    """Create the data directories. Separated from `from_env` on purpose: building a
    configuration must never have a side effect on the disk."""
    for directory in (settings.home, settings.scans_dir, settings.cache_dir):
        directory.mkdir(parents=True, exist_ok=True)


__all__ = [
    "PREFIX", "ENV_FILE", "LlmModeName", "DEFAULT_RATE_LIMITS", "ConfigError",
    "Settings", "parse_env_file", "merge_env", "load_settings", "ensure_directories",
]
