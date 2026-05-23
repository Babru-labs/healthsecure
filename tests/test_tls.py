"""Tests for scanner.modules.tls.

All tests are offline. The HTTP-scheme test uses a tiny stub client (the
TLS module only reads ``client.base_url`` for that path). The expiration
tests call ``_check_cert_expiration`` directly with synthetic ``notAfter``
strings — no network needed.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from scanner.models import Category, Severity
from scanner.modules.tls import CERT_DATE_FORMAT, _check_cert_expiration, scan


class _StubClient:
    """Minimal stand-in for SafeHttpClient — only ``base_url`` is read."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url


def _fmt(dt: datetime) -> str:
    # CERT_DATE_FORMAT is "%b %d %H:%M:%S %Y %Z"; Python's strftime won't
    # populate %Z reliably with a TZ object, so append it ourselves.
    return dt.strftime("%b %d %H:%M:%S %Y") + " GMT"


def test_http_scheme_yields_critical_and_stops() -> None:
    client = _StubClient("http://example.com")
    findings = list(scan(client))  # type: ignore[arg-type]

    assert len(findings) == 1, (
        f"expected exactly one finding (no cert/protocol attempts after "
        f"http detection), got {[f.title for f in findings]}"
    )
    f = findings[0]
    assert f.severity == Severity.CRITICAL
    assert f.cwe == "CWE-319"
    assert f.category == Category.TLS


def test_expired_cert_yields_critical() -> None:
    past = datetime.now(timezone.utc) - timedelta(days=5)
    finding = _check_cert_expiration(_fmt(past), "example.com:443")

    assert finding is not None
    assert finding.severity == Severity.CRITICAL
    assert "expired" in finding.title.lower()
    assert finding.category == Category.TLS


def test_soon_expiring_cert_yields_medium() -> None:
    future = datetime.now(timezone.utc) + timedelta(days=15)
    finding = _check_cert_expiration(_fmt(future), "example.com:443")

    assert finding is not None
    assert finding.severity == Severity.MEDIUM
    assert "expires soon" in finding.title.lower()


def test_long_valid_cert_yields_no_finding() -> None:
    far_future = datetime.now(timezone.utc) + timedelta(days=365)
    finding = _check_cert_expiration(_fmt(far_future), "example.com:443")

    assert finding is None


def test_malformed_not_after_returns_none() -> None:
    finding = _check_cert_expiration("not a real date", "example.com:443")
    assert finding is None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
