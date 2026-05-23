"""Tests for scanner.modules.idor.

Uses a localhost ``http.server`` mock with a function-style router so each
test can configure precisely the (path, method) → response behavior it
needs. No outbound network traffic.
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from scanner.models import Category, Severity
from scanner.modules.idor import (
    _compute_neighbor,
    _looks_like_same_shape,
    scan,
)
from scanner.utils.http_client import SafeHttpClient


HandlerFn = Callable[[str, str], tuple[int, dict[str, str], bytes]]


@contextmanager
def mock_server(
    handler: HandlerFn,
    request_log: list[tuple[str, str]] | None = None,
) -> Iterator[str]:
    """Start an HTTP server on 127.0.0.1 that dispatches via ``handler``.

    ``handler(method, path) -> (status, headers, body_bytes)``. Optionally
    appends ``(method, path)`` tuples to ``request_log`` for verification.
    """

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: object, **_kwargs: object) -> None:
            pass

        def _dispatch(self, method: str) -> None:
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


def _patient_body(patient_id: str) -> bytes:
    return json.dumps(
        {
            "id": patient_id,
            "first_name": "Alice",
            "last_name": "Smith",
            "dob": "1985-03-12",
            "diagnosis": "Type II Diabetes",
            "medications": ["metformin", "atorvastatin"],
        }
    ).encode()


# --- Unit tests on internals ----------------------------------------------


def test_compute_neighbor_numeric_increments() -> None:
    assert _compute_neighbor("1") == "2"
    assert _compute_neighbor("100") == "101"


def test_compute_neighbor_hex_flips_last_char() -> None:
    # "6" is not "0", so it flips to "0"
    assert _compute_neighbor("abc123def456") == "abc123def450"
    # "0" flips to "1"
    assert _compute_neighbor("deadbee0") == "deadbee1"


def test_compute_neighbor_rejects_non_hex() -> None:
    assert _compute_neighbor("user-xyz!") is None
    assert _compute_neighbor("") is None


def test_shape_similarity_passes_on_same_resource() -> None:
    a = _patient_body("1").decode()
    b = _patient_body("2").decode()
    assert _looks_like_same_shape(a, b) is True


def test_shape_similarity_fails_on_error_envelope() -> None:
    a = _patient_body("1").decode()
    b = '{"error":"not found"}'
    assert _looks_like_same_shape(a, b) is False


# --- End-to-end against mock server ---------------------------------------


def test_idor_detected_on_vulnerable_endpoint() -> None:
    def handler(method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        m = re.match(r"^/api/v1/patients/(\d+)$", path)
        if m:
            return (200, {"Content-Type": "application/json"}, _patient_body(m.group(1)))
        return (404, {}, b"")

    with mock_server(handler) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client, test_user_ids=["1"]))

    patient_findings = [
        f for f in findings
        if f.severity == Severity.CRITICAL and "/patients/" in f.location
    ]
    assert len(patient_findings) == 1, (
        f"expected exactly one /patients IDOR finding, got "
        f"{[(f.severity.label, f.location) for f in findings]}"
    )
    f = patient_findings[0]
    assert "/patients/1" in f.location
    assert "/patients/2" in f.location
    assert f.cwe == "CWE-639"
    assert f.category == Category.IDOR


def test_no_idor_when_neighbor_returns_403() -> None:
    def handler(method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        if path == "/api/v1/patients/1":
            return (200, {"Content-Type": "application/json"}, _patient_body("1"))
        if path.startswith("/api/v1/patients/"):
            return (403, {}, b"Forbidden")
        return (404, {}, b"")

    with mock_server(handler) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client, test_user_ids=["1"]))

    assert findings == [], (
        f"expected no findings when neighbor is 403, got "
        f"{[(f.severity.label, f.location) for f in findings]}"
    )


def test_no_idor_when_shapes_differ_significantly() -> None:
    # Large patient record for id=1, tiny error envelope for id=2.
    big_body = json.dumps(
        {
            "id": "1",
            "first_name": "Alice",
            "last_name": "Smith",
            "dob": "1985-03-12",
            "ssn": "redacted",
            "diagnoses": ["d"] * 100,
            "medications": ["m"] * 100,
            "history": ["h"] * 100,
        }
    ).encode()

    def handler(method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        if path == "/api/v1/patients/1":
            return (200, {"Content-Type": "application/json"}, big_body)
        if path == "/api/v1/patients/2":
            return (200, {"Content-Type": "application/json"}, b'{"error":"not found"}')
        return (404, {}, b"")

    with mock_server(handler) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client, test_user_ids=["1"]))

    assert findings == []


def test_uuid_neighbor_flip_probes_expected_url() -> None:
    paths_seen: list[str] = []

    def handler(method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        paths_seen.append(path)
        m = re.match(r"^/api/v1/patients/([a-f0-9]+)$", path)
        if m:
            return (200, {"Content-Type": "application/json"}, _patient_body(m.group(1)))
        return (404, {}, b"")

    with mock_server(handler) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client, test_user_ids=["abc123def456"]))

    # Per spec (anything-not-zero → 0), neighbor of "...456" is "...450".
    assert "/api/v1/patients/abc123def456" in paths_seen
    assert "/api/v1/patients/abc123def450" in paths_seen

    criticals = [
        f for f in findings
        if f.severity == Severity.CRITICAL and "/patients/" in f.location
    ]
    assert criticals, "expected an IDOR finding for the hex/UUID case"


def test_one_finding_per_resource() -> None:
    def handler(method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        m = re.match(r"^/api/v1/patients/(\d+)$", path)
        if m:
            return (200, {"Content-Type": "application/json"}, _patient_body(m.group(1)))
        return (404, {}, b"")

    with mock_server(handler) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client, test_user_ids=["1", "2", "100"]))

    patient_findings = [f for f in findings if "/patients/" in f.location]
    assert len(patient_findings) == 1, (
        f"expected exactly ONE finding for /patients, got {len(patient_findings)}: "
        f"{[f.location for f in patient_findings]}"
    )


def test_only_get_requests_sent() -> None:
    """Safety test: IDOR module must never emit mutating verbs."""
    request_log: list[tuple[str, str]] = []

    def handler(method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        m = re.match(r"^/api/v1/patients/(\w+)$", path)
        if m:
            return (200, {"Content-Type": "application/json"}, _patient_body(m.group(1)))
        return (404, {}, b"")

    with mock_server(handler, request_log=request_log) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        list(scan(client, test_user_ids=["1"]))

    assert request_log, "scan should have made at least one request"
    methods = {m for m, _p in request_log}
    assert methods == {"GET"}, (
        f"IDOR module must send only GET; observed methods: {methods}"
    )


def test_compliance_mapping_pulled_from_central_module() -> None:
    from scanner.compliance import mapping_for

    def handler(method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        m = re.match(r"^/api/v1/patients/(\d+)$", path)
        if m:
            return (200, {"Content-Type": "application/json"}, _patient_body(m.group(1)))
        return (404, {}, b"")

    with mock_server(handler) as base:
        client = SafeHttpClient(base, rate_limit_rps=0)
        findings = list(scan(client, test_user_ids=["1"]))

    expected = mapping_for(Category.IDOR)
    assert findings, "needed at least one finding to assert compliance source"
    for f in findings:
        assert f.compliance.hipaa == expected.hipaa
        assert f.compliance.gdpr == expected.gdpr
        assert f.compliance.hitrust == expected.hitrust
        assert f.compliance.dpdp == expected.dpdp


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
