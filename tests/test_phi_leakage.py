"""Tests for scanner.modules.phi_leakage.

Includes unit tests for redaction and pattern context-sensitivity, plus
end-to-end tests against a localhost ``http.server`` mock so the module
exercises ``SafeHttpClient`` end-to-end without any real network calls.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from scanner.models import Category, Severity
from scanner.modules.phi_leakage import _find_phi, _redact, scan
from scanner.utils.http_client import SafeHttpClient


Route = tuple[int, dict[str, str], str]


@contextmanager
def mock_server(routes: dict[str, Route]) -> Iterator[str]:
    """Start a localhost HTTP server that serves the given routes.

    ``routes`` maps URL path to ``(status_code, headers, body)``. Any path
    not in the map returns 404 with an empty body.
    """

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: object, **_kwargs: object) -> None:
            pass

        def _send(self, status: int, headers: dict[str, str], body: bytes) -> None:
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802 — http.server API
            route = routes.get(self.path)
            if route is None:
                self._send(404, {}, b"")
                return
            status, headers, body = route
            self._send(status, headers, body.encode())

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


# --- Redaction -------------------------------------------------------------


def test_redact_long_value_keeps_first_and_last_two() -> None:
    assert _redact("123-45-6789") == "12*******89"


def test_redact_short_value_fully_masked() -> None:
    assert _redact("abc") == "***"


def test_redact_exactly_four_chars_fully_masked() -> None:
    assert _redact("abcd") == "****"


# --- Pattern detection -----------------------------------------------------


def test_ssn_detected() -> None:
    hits = _find_phi("user ssn is 123-45-6789 today")
    assert any(h.phi_type == "SSN" and h.raw == "123-45-6789" for h in hits)


def test_npi_without_context_not_flagged() -> None:
    hits = _find_phi("session counter 1234567890 reached")
    assert not any(h.phi_type == "NPI" for h in hits)


def test_npi_with_context_flagged() -> None:
    hits = _find_phi("NPI: 1234567890")
    assert any(h.phi_type == "NPI" and h.raw == "1234567890" for h in hits)


def test_icd10_without_context_not_flagged() -> None:
    hits = _find_phi("model A12 launched")
    assert not any(h.phi_type == "ICD-10" for h in hits)


def test_icd10_with_context_flagged() -> None:
    hits = _find_phi("diagnosis code: A12.3")
    assert any(h.phi_type == "ICD-10" and h.raw == "A12.3" for h in hits)


def test_phi_hit_cap_enforced() -> None:
    text = " ".join("123-45-6789" for _ in range(50))
    hits = _find_phi(text)
    assert len(hits) <= 10


# --- End-to-end against mock server ----------------------------------------


def test_phi_in_unauth_health_endpoint_yields_critical() -> None:
    routes: dict[str, Route] = {
        "/": (200, {"Content-Type": "application/json"}, '{"app":"ok"}'),
        "/health": (
            200,
            {"Content-Type": "application/json"},
            '{"status":"ok","admin_ssn":"123-45-6789"}',
        ),
    }
    with mock_server(routes) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client))

    criticals = [f for f in findings if f.severity == Severity.CRITICAL]
    assert criticals, (
        f"expected at least one CRITICAL finding, got "
        f"{[(f.severity.label, f.location) for f in findings]}"
    )
    assert any("/health" in f.location for f in criticals)
    assert all(f.category == Category.PHI_LEAKAGE for f in criticals)
    # Redaction: raw SSN must not appear in evidence
    for f in criticals:
        assert "123-45-6789" not in f.evidence


def test_phi_echoed_in_error_response_yields_high() -> None:
    routes: dict[str, Route] = {
        "/": (200, {"Content-Type": "application/json"}, '{"app":"ok"}'),
        "/api/v1/patients/999999999": (
            404,
            {"Content-Type": "application/json"},
            '{"error":"Patient not found: John Doe, SSN 123-45-6789"}',
        ),
    }
    with mock_server(routes) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client))

    highs = [f for f in findings if f.severity == Severity.HIGH]
    assert highs, (
        f"expected at least one HIGH finding, got "
        f"{[(f.severity.label, f.location) for f in findings]}"
    )
    assert any("999999999" in f.location for f in highs)
    assert all("123-45-6789" not in f.evidence for f in highs)


def test_clean_response_yields_no_findings() -> None:
    routes: dict[str, Route] = {
        "/": (200, {"Content-Type": "application/json"}, '{"app":"ok"}'),
    }
    with mock_server(routes) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client))

    assert findings == [], (
        f"expected no findings on clean server, got "
        f"{[(f.severity.label, f.title) for f in findings]}"
    )


def test_phi_in_response_header_yields_single_finding() -> None:
    """A header that matches both a suspicious name AND a PHI value pattern
    must produce one combined finding, not two."""
    routes: dict[str, Route] = {
        "/": (
            200,
            {"X-User-Email": "demo@example.com"},
            '{"app":"ok"}',
        ),
    }
    with mock_server(routes) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client))

    header_findings = [
        f for f in findings
        if f.severity == Severity.HIGH and f.cwe == "CWE-200"
    ]
    assert len(header_findings) == 1, (
        f"expected exactly one PHI-header finding, got {len(header_findings)}: "
        f"{[f.title for f in header_findings]}"
    )
    f = header_findings[0]
    assert "X-User-Email" in f.title, f"title was: {f.title!r}"
    # Evidence should reference both signals: name match + value pattern.
    assert "X-User-Email" in f.evidence
    assert "header name matches" in f.evidence.lower()
    assert "value contains" in f.evidence.lower()
    # Raw email must be redacted.
    assert "demo@example.com" not in f.evidence


def test_compliance_mapping_pulled_from_central_module() -> None:
    """Findings must source HIPAA/GDPR/etc. citations from scanner.compliance."""
    from scanner.compliance import mapping_for

    routes: dict[str, Route] = {
        "/health": (
            200,
            {"Content-Type": "application/json"},
            '{"admin_ssn":"123-45-6789"}',
        ),
    }
    with mock_server(routes) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client))

    expected = mapping_for(Category.PHI_LEAKAGE)
    assert findings, "needed at least one finding to assert compliance source"
    for f in findings:
        assert f.compliance.hipaa == expected.hipaa
        assert f.compliance.gdpr == expected.gdpr
        assert f.compliance.hitrust == expected.hitrust
        assert f.compliance.dpdp == expected.dpdp


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
