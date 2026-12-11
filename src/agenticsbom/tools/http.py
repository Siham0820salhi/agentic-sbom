"""The single network door of the project.

Every call to OSV, NVD, GHSA, EPSS or KEV goes through here. The architecture test
enforces it: no other module may import `httpx`, `requests`, `urllib.request` or
`socket`.

Design rules (docs/step7_langgraph_workflow.md section 7, step 10 section 6.5):

- **An expected failure is a value, not an exception.** A 429, a timeout or an
  unreachable host returns an `HttpResult` with its outcome, and the caller turns that
  into a source status. Nothing raises in the normal course of a scan.
- **Retries live here and nowhere else.** Not in LangGraph, not in the connectors
  (decision of step 7). `Retry-After` is honoured when the server sends it, otherwise
  an exponential backoff with a cap applies.
- **A response is bounded.** Beyond `http_max_response_bytes` the body is dropped
  rather than parsed: a scanner must not be killed by one huge answer.
- **No redirect to another host.** A redirection that changes host is refused, because
  it could send an API key somewhere it does not belong.
- **Offline mode is a real mode**, not an error: `AGENTICSBOM_OFFLINE=true` makes every
  call return `UNAVAILABLE` without touching the network, for a demo without internet.

Secrets never appear in a result: the error messages pass through the redaction of
`security/secrets.py`.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional
from urllib.parse import urlparse

import httpx

from agenticsbom.config import Settings
from agenticsbom.security.secrets import SecretRegistry, safe_exception_message

#: Codes worth trying again: the server is overloaded or temporarily broken.
RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})

#: Caps the exponential backoff, and caps what a server may ask with Retry-After.
MAX_BACKOFF_SECONDS = 30.0

Outcome = str  # OK | RATE_LIMITED | UNAVAILABLE | TOO_LARGE | INVALID_JSON | BLOCKED | OFFLINE


@dataclass(frozen=True)
class HttpResult:
    """What a call gives back. Never an exception for an expected failure."""
    outcome: Outcome
    status_code: Optional[int] = None
    data: Optional[Any] = None
    error: Optional[str] = None
    attempts: int = 1
    retry_after: Optional[float] = None
    bytes_read: int = 0

    @property
    def ok(self) -> bool:
        return self.outcome == "OK"


def parse_retry_after(value: Optional[str]) -> Optional[float]:
    """Seconds to wait, from the header. Only the numeric form is honoured; an HTTP
    date would need a trusted clock, so it falls back to the backoff."""
    if not value:
        return None
    try:
        seconds = float(value.strip())
    except ValueError:
        return None
    if seconds < 0:
        return None
    return min(seconds, MAX_BACKOFF_SECONDS)


def backoff_delay(attempt: int, base: float = 0.5) -> float:
    """0.5s, 1s, 2s, 4s... capped. Deterministic: no jitter, so tests are stable."""
    return min(base * (2 ** (attempt - 1)), MAX_BACKOFF_SECONDS)


def same_host(first: str, second: str) -> bool:
    one, two = urlparse(first), urlparse(second)
    return (one.hostname or "").lower() == (two.hostname or "").lower()


@dataclass
class HttpClient:
    """One client per process, built by the wiring from the settings."""
    settings: Settings
    transport: Optional[httpx.BaseTransport] = None
    secrets: Optional[SecretRegistry] = None
    sleep: Callable[[float], None] = time.sleep
    user_agent: str = "agenticsbom/0.1"
    _client: httpx.Client = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._client = httpx.Client(
            timeout=self.settings.http_timeout_s,
            transport=self.transport,
            follow_redirects=False,  # checked by hand, see _follow
            headers={"User-Agent": self.user_agent, "Accept": "application/json"},
        )

    # ------------------------------------------------------------------ public
    def get_json(
        self,
        url: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        headers: Optional[Mapping[str, str]] = None,
    ) -> HttpResult:
        return self._request("GET", url, params=params, headers=headers)

    def post_json(
        self,
        url: str,
        payload: Any,
        *,
        headers: Optional[Mapping[str, str]] = None,
    ) -> HttpResult:
        """OSV queries several packages in one POST (`querybatch`)."""
        return self._request("POST", url, json=payload, headers=headers)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    # ----------------------------------------------------------------- private
    def _request(self, method: str, url: str, **kwargs: Any) -> HttpResult:
        if self.settings.offline:
            return HttpResult(outcome="OFFLINE", attempts=0,
                              error="offline mode: no network call was made")

        attempts = 0
        last: Optional[HttpResult] = None
        max_attempts = self.settings.http_max_retries + 1

        while attempts < max_attempts:
            attempts += 1
            result = self._attempt(method, url, attempts, **kwargs)
            if result.ok or result.outcome in ("INVALID_JSON", "TOO_LARGE", "BLOCKED"):
                return result
            last = result
            if result.status_code is not None and result.status_code not in RETRYABLE_STATUS:
                return result
            if attempts < max_attempts:
                self.sleep(result.retry_after
                           if result.retry_after is not None
                           else backoff_delay(attempts))

        return last or HttpResult(outcome="UNAVAILABLE", attempts=attempts,
                                  error="no attempt was made")

    def _attempt(self, method: str, url: str, attempts: int, **kwargs: Any) -> HttpResult:
        try:
            response = self._follow(method, url, **kwargs)
        except httpx.TimeoutException as exc:
            return HttpResult(outcome="UNAVAILABLE", attempts=attempts,
                              error=f"timeout: {self._clean(exc)}")
        except httpx.HTTPError as exc:
            return HttpResult(outcome="UNAVAILABLE", attempts=attempts,
                              error=self._clean(exc))
        except ValueError as exc:  # raised by _follow for a cross-host redirect
            return HttpResult(outcome="BLOCKED", attempts=attempts, error=str(exc))

        body = response.content
        if len(body) > self.settings.http_max_response_bytes:
            return HttpResult(
                outcome="TOO_LARGE", status_code=response.status_code, attempts=attempts,
                bytes_read=len(body),
                error=(f"response of {len(body)} bytes exceeds the limit of "
                       f"{self.settings.http_max_response_bytes}"),
            )

        if response.status_code == 429:
            return HttpResult(outcome="RATE_LIMITED", status_code=429, attempts=attempts,
                              retry_after=parse_retry_after(
                                  response.headers.get("Retry-After")),
                              bytes_read=len(body), error="rate limited by the server")

        if response.status_code >= 400:
            return HttpResult(outcome="UNAVAILABLE", status_code=response.status_code,
                              attempts=attempts, bytes_read=len(body),
                              error=f"HTTP {response.status_code}")

        try:
            data = response.json()
        except ValueError as exc:
            return HttpResult(outcome="INVALID_JSON", status_code=response.status_code,
                              attempts=attempts, bytes_read=len(body),
                              error=f"the answer is not JSON: {self._clean(exc)}")

        return HttpResult(outcome="OK", status_code=response.status_code, data=data,
                          attempts=attempts, bytes_read=len(body))

    def _follow(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        """At most three redirects, and never to another host."""
        current = url
        for _ in range(4):
            response = self._client.request(method, current, **kwargs)
            if not response.is_redirect:
                return response
            location = response.headers.get("Location", "")
            target = str(httpx.URL(current).join(location))
            if not same_host(url, target):
                raise ValueError(f"refused redirect to another host: {urlparse(target).hostname}")
            current = target
            kwargs.pop("json", None)  # a redirected POST must not replay its body
        raise ValueError("too many redirects")

    def _clean(self, exc: BaseException) -> str:
        return safe_exception_message(exc, self.secrets)


__all__ = [
    "RETRYABLE_STATUS", "MAX_BACKOFF_SECONDS", "HttpResult", "HttpClient",
    "parse_retry_after", "backoff_delay", "same_host",
]
