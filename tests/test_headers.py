"""Tests for scanner.modules.headers.

Mocks a localhost HTTP server with controllable response headers. The
mock overrides ``send_response`` to suppress the auto-added Server header
that ``http.server`` would otherwise emit, so info-disclosure tests are
deterministic.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from scanner.models import Category, Severity
from scanner.modules.headers import scan
from scanner.utils.http_client import SafeHttpClient


@contextmanager
def mock_server(response_headers: dict[str, str]) -> Iterator[str]:
    """Serve ``{"app":"ok"}`` on / with exactly the headers given.

    Only Date is auto-added by the handler (Server is suppressed).
    """

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: object, **_kwargs: object) -> None:
            pass

        def send_response(self, code: int, message: str | None = None) -> None:
            # Reimplement to skip the auto-Server header so the test owns
            # exactly which headers are sent.
            self.log_request(code)
            self.send_response_only(code, message)
            self.send_header("Date", self.date_time_string())

        def do_GET(self) -> None:  # noqa: N802
            body = b'{"app":"ok"}'
            self.send_response(200)
            for k, v in response_headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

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


CORRECT_HEADERS: dict[str, str] = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=()",
}


def test_no_security_headers_yields_six_findings() -> None:
    with mock_server({}) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client))

    header_findings = [
        f for f in findings
        if f.category in (Category.SECURITY_HEADERS, Category.TRANSMISSION_HEADERS)
    ]
    misconfig_findings = [
        f for f in findings if f.category == Category.MISCONFIG
    ]
    assert len(header_findings) == 6, (
        f"expected 6 header findings (security + transmission), got "
        f"{[(f.category.value, f.title) for f in header_findings]}"
    )
    # HSTS and Referrer-Policy are transmission-security controls; the
    # remaining four are general security headers.
    transmission = [
        f for f in header_findings if f.category == Category.TRANSMISSION_HEADERS
    ]
    security = [
        f for f in header_findings if f.category == Category.SECURITY_HEADERS
    ]
    assert len(transmission) == 2
    assert len(security) == 4
    assert misconfig_findings == [], (
        f"expected zero misconfig (info-disclosure) findings, got "
        f"{[f.title for f in misconfig_findings]}"
    )


def test_all_headers_correctly_configured_yields_no_findings() -> None:
    with mock_server(CORRECT_HEADERS) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client))

    assert findings == [], (
        f"expected no findings on fully-configured server, got "
        f"{[(f.severity.label, f.title) for f in findings]}"
    )


def test_weak_hsts_max_age_yields_weak_finding() -> None:
    headers = dict(CORRECT_HEADERS)
    headers["Strict-Transport-Security"] = "max-age=60"

    with mock_server(headers) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client))

    weak_hsts = [
        f for f in findings if f.title == "Weak Strict-Transport-Security configuration"
    ]
    assert len(weak_hsts) == 1, (
        f"expected exactly one weak-HSTS finding, got {[f.title for f in findings]}"
    )
    assert weak_hsts[0].severity == Severity.LOW


def test_csp_frame_ancestors_satisfies_xfo() -> None:
    headers = {
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        # No X-Frame-Options header.
    }
    with mock_server(headers) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client))

    xfo_findings = [f for f in findings if "X-Frame-Options" in f.title]
    assert xfo_findings == [], (
        f"expected no X-Frame-Options finding when CSP frame-ancestors is set, "
        f"got {[f.title for f in xfo_findings]}"
    )


def test_server_header_yields_one_misconfig_finding() -> None:
    headers = dict(CORRECT_HEADERS)
    headers["Server"] = "nginx/1.21.0"

    with mock_server(headers) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client))

    misconfig = [f for f in findings if f.category == Category.MISCONFIG]
    assert len(misconfig) == 1
    assert "server" in misconfig[0].title.lower()
    assert "nginx/1.21.0" in misconfig[0].evidence


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
