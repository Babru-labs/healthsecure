"""End-to-end smoke test for scanner.core wiring up all modules.

Spins up one localhost HTTP server with two vulnerabilities (PHI in
``/health``, IDOR on ``/api/v1/patients/{id}``) and asserts that a single
``Scanner().scan(target)`` call surfaces critical findings from both
modules without any per-module error.
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

from scanner.core import Scanner
from scanner.models import Category, ScanTarget, Severity


@contextmanager
def _vulnerable_server() -> Iterator[str]:
    """Mock server vulnerable to PHI leakage AND IDOR."""

    def _handle(path: str) -> tuple[int, dict[str, str], bytes]:
        if path == "/health":
            body = json.dumps(
                {"status": "ok", "admin_ssn": "123-45-6789"}
            ).encode()
            return (200, {"Content-Type": "application/json"}, body)
        m = re.match(r"^/api/v1/patients/(\d+)$", path)
        if m:
            pid = m.group(1)
            body = json.dumps(
                {
                    "id": pid,
                    "first_name": "Alice",
                    "last_name": "Smith",
                    "dob": "1985-03-12",
                    "diagnosis": "Type II Diabetes",
                    "medications": ["metformin", "atorvastatin"],
                }
            ).encode()
            return (200, {"Content-Type": "application/json"}, body)
        return (404, {}, b"")

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *_a: object, **_kw: object) -> None:
            pass

        def do_GET(self) -> None:  # noqa: N802
            status, headers, body = _handle(self.path)
            self.send_response(status)
            for k, v in headers.items():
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


def test_scanner_runs_all_modules_against_vulnerable_target() -> None:
    with _vulnerable_server() as base_url:
        target = ScanTarget(
            url=base_url,
            test_user_ids=["1"],
            rate_limit_rps=0,
        )
        result = Scanner().scan(target)

    assert result.errors == [], (
        f"expected no per-module errors, got: {result.errors}"
    )
    assert "phi_leakage" in result.modules_run
    assert "idor" in result.modules_run

    criticals = [f for f in result.findings if f.severity == Severity.CRITICAL]
    phi_criticals = [f for f in criticals if f.category == Category.PHI_LEAKAGE]
    idor_criticals = [f for f in criticals if f.category == Category.IDOR]

    assert phi_criticals, (
        f"expected at least one CRITICAL phi_leakage finding; got "
        f"{[(f.severity.label, f.category.value) for f in result.findings]}"
    )
    assert idor_criticals, (
        f"expected at least one CRITICAL idor finding; got "
        f"{[(f.severity.label, f.category.value) for f in result.findings]}"
    )
    assert result.completed_at is not None
