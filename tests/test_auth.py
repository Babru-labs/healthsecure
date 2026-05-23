"""Tests for scanner.modules.auth.

Mock localhost server with method+path dispatch and a request log so the
safety hardcap (5 POSTs maximum per login path) can be verified directly.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from scanner.models import Category, Severity
from scanner.modules.auth import (
    LOGIN_PROBE_ATTEMPTS,
    UNAUTH_PROBE_PATHS,
    scan,
)
from scanner.utils.http_client import SafeHttpClient


HandlerFn = Callable[[str, str], tuple[int, dict[str, str], bytes]]


@contextmanager
def mock_server(
    handler: HandlerFn,
    request_log: list[tuple[str, str]] | None = None,
) -> Iterator[str]:
    """Start an HTTP server dispatching every method via ``handler``."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: object, **_kwargs: object) -> None:
            pass

        def _dispatch(self, method: str) -> None:
            content_length = int(self.headers.get("Content-Length", 0) or 0)
            if content_length > 0:
                self.rfile.read(content_length)
            if request_log is not None:
                request_log.append((method, self.path))
            status, headers, body = handler(method, self.path)
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._dispatch("PUT")

        def do_DELETE(self) -> None:  # noqa: N802
            self._dispatch("DELETE")

        def do_PATCH(self) -> None:  # noqa: N802
            self._dispatch("PATCH")

        def do_HEAD(self) -> None:  # noqa: N802
            self._dispatch("HEAD")

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._dispatch("OPTIONS")

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_unauthenticated_access_yields_critical() -> None:
    def handle(method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        if path == "/api/v1/users":
            body = json.dumps(
                {"users": [{"id": 1, "name": "alice"}, {"id": 2, "name": "bob"}]}
            ).encode()
            return (200, {"Content-Type": "application/json"}, body)
        return (404, {}, b"")

    with mock_server(handle) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client))

    matching = [
        f for f in findings
        if f.severity == Severity.CRITICAL
        and f.cwe == "CWE-306"
        and "/api/v1/users" in f.location
    ]
    assert len(matching) == 1, (
        f"expected exactly one CRITICAL unauth finding for /api/v1/users, "
        f"got {[(f.severity.label, f.location, f.cwe) for f in findings]}"
    )


def test_all_protected_paths_returning_401_yields_no_findings() -> None:
    def handle(method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        if path in UNAUTH_PROBE_PATHS:
            return (401, {}, b'{"error":"unauthorized"}')
        return (404, {}, b"")

    with mock_server(handle) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client))

    unauth_findings = [f for f in findings if f.cwe == "CWE-306"]
    assert unauth_findings == []


def test_login_with_no_rate_limit_yields_one_finding_and_exactly_five_posts() -> None:
    request_log: list[tuple[str, str]] = []

    def handle(method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        if path == "/api/v1/auth/login" and method == "POST":
            return (401, {}, b'{"error":"bad credentials"}')
        return (404, {}, b"")

    with mock_server(handle, request_log=request_log) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client))

    rate_limit_findings = [f for f in findings if f.cwe == "CWE-307"]
    assert len(rate_limit_findings) == 1
    assert "/api/v1/auth/login" in rate_limit_findings[0].location

    posts_to_login = [
        (m, p) for m, p in request_log
        if m == "POST" and p == "/api/v1/auth/login"
    ]
    assert len(posts_to_login) == LOGIN_PROBE_ATTEMPTS == 5, (
        f"safety hardcap violated: expected exactly 5 POSTs to login path, "
        f"got {len(posts_to_login)}"
    )


def test_rate_limit_appears_on_third_attempt_yields_no_finding() -> None:
    counter = {"n": 0}

    def handle(method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        if path == "/api/v1/auth/login" and method == "POST":
            counter["n"] += 1
            if counter["n"] >= 3:
                return (429, {}, b'{"error":"too many requests"}')
            return (401, {}, b'{"error":"bad credentials"}')
        return (404, {}, b"")

    with mock_server(handle) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client))

    rate_limit_findings = [f for f in findings if f.cwe == "CWE-307"]
    assert rate_limit_findings == [], (
        f"a 429 response should suppress the rate-limit finding, got "
        f"{[f.title for f in rate_limit_findings]}"
    )


def test_two_vulnerable_login_paths_yield_only_one_finding() -> None:
    def handle(method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        if path in ("/api/v1/auth/login", "/login") and method == "POST":
            return (401, {}, b'{"error":"bad credentials"}')
        return (404, {}, b"")

    with mock_server(handle) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client))

    rate_limit_findings = [f for f in findings if f.cwe == "CWE-307"]
    assert len(rate_limit_findings) == 1, (
        f"expected one finding regardless of how many login paths are "
        f"vulnerable, got {[f.location for f in rate_limit_findings]}"
    )


def test_safety_hardcap_constant_is_five() -> None:
    """Regression guard: the brute-force ceiling must stay at 5."""
    assert LOGIN_PROBE_ATTEMPTS == 5


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
