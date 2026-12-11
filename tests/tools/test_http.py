"""HTTP client tests (task E1-01).

Every case is played through an `httpx.MockTransport`: no network, no waiting (the
sleep is injected and only recorded).
"""
import httpx
import pytest

from agenticsbom.config import PREFIX, Settings
from agenticsbom.security.secrets import SecretRegistry
from agenticsbom.tools.http import (
    MAX_BACKOFF_SECONDS, HttpClient, backoff_delay, parse_retry_after, same_host,
)

URL = "https://api.osv.dev/v1/query"
SECRET = "sk-live-0123456789abcdef"


def settings(**env):
    return Settings.from_env(env)


class Recorder:
    """Replaces time.sleep: records the delays instead of waiting."""

    def __init__(self):
        self.delays = []

    def __call__(self, seconds):
        self.delays.append(seconds)


def client(handler, **env):
    return HttpClient(settings=settings(**env),
                      transport=httpx.MockTransport(handler),
                      sleep=Recorder())


def answering(*responses):
    """A handler serving the given responses in order, then repeating the last one."""
    calls = []

    def handler(request):
        calls.append(request)
        index = min(len(calls) - 1, len(responses) - 1)
        return responses[index]

    handler.calls = calls
    return handler


# ==================================================================== helpers
class TestHelpers:
    @pytest.mark.parametrize("raw, expected", [
        ("5", 5.0), ("0", 0.0), ("2.5", 2.5), (None, None), ("", None),
        ("Wed, 21 Oct 2026 07:28:00 GMT", None), ("-1", None), ("abc", None),
    ])
    def test_retry_after(self, raw, expected):
        assert parse_retry_after(raw) == expected

    def test_retry_after_is_capped(self):
        """A server must not be able to freeze a scan for an hour."""
        assert parse_retry_after("3600") == MAX_BACKOFF_SECONDS

    def test_backoff_doubles_then_stops(self):
        delays = [backoff_delay(n) for n in range(1, 10)]
        assert delays[:4] == [0.5, 1.0, 2.0, 4.0]
        assert max(delays) == MAX_BACKOFF_SECONDS

    @pytest.mark.parametrize("a, b, expected", [
        ("https://x.dev/a", "https://x.dev/b", True),
        ("https://x.dev/a", "https://X.DEV/b", True),
        ("https://x.dev/a", "https://evil.dev/b", False),
    ])
    def test_same_host(self, a, b, expected):
        assert same_host(a, b) is expected


# ================================================================ nominal case
class TestNominal:
    def test_a_json_answer_is_returned(self):
        handler = answering(httpx.Response(200, json={"vulns": []}))
        result = client(handler).get_json(URL)
        assert result.ok and result.data == {"vulns": []} and result.attempts == 1

    def test_a_post_carries_its_payload(self):
        handler = answering(httpx.Response(200, json={"results": []}))
        result = client(handler).post_json(URL, {"queries": [{"package": {}}]})
        assert result.ok and b"queries" in handler.calls[0].content

    def test_the_user_agent_identifies_the_tool(self):
        handler = answering(httpx.Response(200, json={}))
        client(handler).get_json(URL)
        assert "agenticsbom" in handler.calls[0].headers["user-agent"]


# ===================================================================== retries
class TestRetries:
    def test_a_429_is_retried_then_succeeds(self):
        handler = answering(httpx.Response(429, headers={"Retry-After": "2"}),
                            httpx.Response(200, json={"ok": True}))
        http = client(handler)
        result = http.get_json(URL)
        assert result.ok and result.attempts == 2
        assert http.sleep.delays == [2.0]  # the server's delay, honoured

    def test_without_retry_after_the_backoff_applies(self):
        handler = answering(httpx.Response(503), httpx.Response(200, json={}))
        http = client(handler)
        http.get_json(URL)
        assert http.sleep.delays == [backoff_delay(1)]

    def test_retries_stop_at_the_configured_number(self):
        handler = answering(httpx.Response(429))
        http = client(handler, **{PREFIX + "HTTP_MAX_RETRIES": "2"})
        result = http.get_json(URL)
        assert result.attempts == 3 and result.outcome == "RATE_LIMITED"
        assert len(handler.calls) == 3

    def test_a_timeout_is_retried(self):
        calls = []

        def handler(request):
            calls.append(request)
            if len(calls) == 1:
                raise httpx.ReadTimeout("too slow", request=request)
            return httpx.Response(200, json={})

        assert client(handler).get_json(URL).ok

    def test_a_404_is_not_retried(self):
        """A missing advisory is an answer, not a transient failure."""
        handler = answering(httpx.Response(404))
        result = client(handler).get_json(URL)
        assert result.outcome == "UNAVAILABLE" and result.attempts == 1

    def test_an_expected_failure_is_a_value_not_an_exception(self):
        handler = answering(httpx.Response(500))
        result = client(handler).get_json(URL)
        assert result.ok is False and result.error


# ======================================================================= limits
class TestLimits:
    def test_a_too_large_answer_is_dropped_not_parsed(self):
        handler = answering(httpx.Response(200, json={"big": "x" * 500}))
        result = client(handler, **{PREFIX + "HTTP_MAX_RESPONSE_BYTES": "100"}).get_json(URL)
        assert result.outcome == "TOO_LARGE" and result.data is None

    def test_the_size_limit_is_not_retried(self):
        handler = answering(httpx.Response(200, json={"big": "x" * 500}))
        http = client(handler, **{PREFIX + "HTTP_MAX_RESPONSE_BYTES": "100"})
        http.get_json(URL)
        assert len(handler.calls) == 1

    def test_a_non_json_answer_is_reported(self):
        handler = answering(httpx.Response(200, text="<html>maintenance</html>"))
        result = client(handler).get_json(URL)
        assert result.outcome == "INVALID_JSON" and result.data is None

    def test_offline_mode_makes_no_call(self):
        handler = answering(httpx.Response(200, json={}))
        result = client(handler, **{PREFIX + "OFFLINE": "true"}).get_json(URL)
        assert result.outcome == "OFFLINE" and handler.calls == []


# ================================================================== redirects
class TestRedirects:
    def test_a_redirect_on_the_same_host_is_followed(self):
        handler = answering(httpx.Response(302, headers={"Location": "/v1/other"}),
                            httpx.Response(200, json={"ok": True}))
        assert client(handler).get_json(URL).ok

    def test_a_redirect_to_another_host_is_refused(self):
        """It could send an API key to a server that has no business with it."""
        handler = answering(httpx.Response(302, headers={"Location": "https://evil.dev/x"}))
        result = client(handler).get_json(URL)
        assert result.outcome == "BLOCKED" and "another host" in result.error

    def test_a_redirect_loop_is_cut(self):
        handler = answering(httpx.Response(302, headers={"Location": "/loop"}))
        assert client(handler).get_json(URL).outcome == "BLOCKED"


# ===================================================================== secrets
class TestSecrets:
    def test_a_key_in_an_error_is_redacted(self):
        def handler(request):
            raise httpx.ConnectError(f"failed to reach ?apiKey={SECRET}", request=request)

        http = HttpClient(settings=settings(), transport=httpx.MockTransport(handler),
                          sleep=Recorder(), secrets=SecretRegistry([SECRET]))
        assert SECRET not in (http.get_json(URL).error or "")

    def test_the_client_repr_holds_no_secret(self):
        http = HttpClient(settings=settings(LLM_API_KEY=SECRET),
                          transport=httpx.MockTransport(answering(httpx.Response(200, json={}))))
        assert SECRET not in repr(http)
