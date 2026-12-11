"""Masking of secrets in anything the project writes down.

`config.Settings` keeps keys in `SecretStr`, so they cannot leak through a repr or an
export. But a key can still reach a log or an error message by another road: an HTTP
library that prints the request URL with its query string, an exception that quotes the
`Authorization` header, a tool that echoes its own arguments.

This module closes that road (step 10 section 6.2). Two complementary defences:

1. **Known values.** Whatever the project has been told is a secret is replaced wherever
   it appears, even in the middle of a word.
2. **Known shapes.** `Authorization: Bearer ...`, `api_key=...`, `?token=...` are
   redacted even when the value was never registered, which covers the keys of third
   parties and the ones a user pasted by mistake.

Known limit: a secret shorter than `MIN_SECRET_LENGTH` is not registered, because
replacing a four-character string everywhere would corrupt ordinary text. Short keys
must be kept out of logs by the caller.
"""
from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from typing import Optional, Union

from pydantic import SecretStr

from agenticsbom.config import Settings

REDACTED = "***REDACTED***"
MIN_SECRET_LENGTH = 8
MAX_EXCEPTION_LENGTH = 300

_AUTH_HEADER = re.compile(
    r"(?i)(authorization\s*[:=]\s*)((?:bearer|basic|token)\s+)?([^\s,;\"']+)"
)
#: The optional quote before the separator covers the JSON form `"api-key": "value"`,
#: where the name itself is quoted.
_NAMED_SECRET = re.compile(
    r"(?i)\b(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token"
    r"|client[_-]?secret|secret|password|passwd|pwd|token)\b"
    r"([\"']?\s*[:=]\s*)([\"']?)([^\s\"'&,;}]+)\3"
)
_URL_PARAM = re.compile(
    r"(?i)([?&](?:api_?key|apikey|access_?token|token|key)=)([^&\s\"']+)"
)


def redact_patterns(text: str) -> str:
    """Redact the shapes a secret usually takes, without knowing its value."""
    text = _AUTH_HEADER.sub(lambda m: m.group(1) + (m.group(2) or "") + REDACTED, text)
    text = _NAMED_SECRET.sub(
        lambda m: m.group(1) + m.group(2) + m.group(3) + REDACTED + m.group(3), text
    )
    text = _URL_PARAM.sub(lambda m: m.group(1) + REDACTED, text)
    return text


class SecretRegistry:
    """The secret values this process knows about.

    Values are replaced longest first, so that a key which contains another one cannot
    be partially revealed.
    """

    def __init__(self, values: Iterable[Union[str, SecretStr, None]] = ()):
        self._values: list[str] = []
        for value in values:
            self.add(value)

    def add(self, value: Union[str, SecretStr, None]) -> bool:
        """Returns True when the value was registered. Too short or empty: ignored."""
        if value is None:
            return False
        raw = value.get_secret_value() if isinstance(value, SecretStr) else str(value)
        raw = raw.strip()
        if len(raw) < MIN_SECRET_LENGTH or raw in self._values:
            return False
        self._values.append(raw)
        self._values.sort(key=len, reverse=True)
        return True

    @classmethod
    def from_settings(cls, settings: Settings) -> "SecretRegistry":
        return cls([settings.llm_api_key, settings.nvd_api_key])

    def redact(self, text: Optional[str]) -> str:
        """Replace every known value, then every known shape. Never raises."""
        if text is None:
            return ""
        result = text if isinstance(text, str) else str(text)
        for value in self._values:
            if value in result:
                result = result.replace(value, REDACTED)
        return redact_patterns(result)

    def __len__(self) -> int:
        return len(self._values)


def safe_exception_message(
    exc: BaseException,
    registry: Optional[SecretRegistry] = None,
    *,
    max_length: int = MAX_EXCEPTION_LENGTH,
) -> str:
    """Message of an exception, redacted and bounded, ready for `NodeError.message`.

    The exception class is not included: `NodeError.exception_type` carries it
    separately, as `type(exc).__name__`.
    """
    registry = registry or SecretRegistry()
    message = registry.redact(str(exc)).strip() or type(exc).__name__
    return message[:max_length]


class SecretFilter(logging.Filter):
    """Redacts the message of every log record that goes through a handler.

    It renders the record first (`getMessage`), redacts the result and clears the
    arguments, so that a secret passed as a `%s` argument cannot slip through.
    The traceback of an exception is NOT covered here: use `SecretFormatter` for that.
    """

    def __init__(self, registry: Optional[SecretRegistry] = None):
        super().__init__()
        self.registry = registry or SecretRegistry()

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self.registry.redact(record.getMessage())
        record.args = ()
        return True


class SecretFormatter(logging.Formatter):
    """Redacts the whole formatted line, traceback included. This is the one to install
    on the handlers of a scan, because an exception text often carries a URL."""

    def __init__(self, fmt: Optional[str] = None, datefmt: Optional[str] = None,
                 registry: Optional[SecretRegistry] = None):
        super().__init__(fmt, datefmt)
        self.registry = registry or SecretRegistry()

    def format(self, record: logging.LogRecord) -> str:
        return self.registry.redact(super().format(record))


__all__ = [
    "REDACTED", "MIN_SECRET_LENGTH", "MAX_EXCEPTION_LENGTH",
    "redact_patterns", "SecretRegistry", "safe_exception_message",
    "SecretFilter", "SecretFormatter",
]
