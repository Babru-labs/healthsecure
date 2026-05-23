"""End-to-end smoke test against the bundled vulnerable Flask app.

Exercises Scanner against a real WSGI app, then renders the HTML report.
Asserts every check module produced at least one finding in its category.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

pytest.importorskip("flask", reason="flask is required for the bundled demo target")

from reports.html_report import HtmlReport  # noqa: E402
from scanner._demo_target import vulnerable_app_server  # noqa: E402
from scanner.core import Scanner  # noqa: E402
from scanner.models import Category, ScanTarget, Severity  # noqa: E402


@pytest.fixture
def vulnerable_url() -> Iterator[str]:
    with vulnerable_app_server() as url:
        yield url


def test_full_scan_against_vulnerable_app(vulnerable_url: str) -> None:
    target = ScanTarget(
        url=vulnerable_url,
        test_user_ids=["1"],
        rate_limit_rps=0,
    )
    result = Scanner().scan(target)

    assert result.errors == [], f"unexpected scan errors: {result.errors}"

    categories_with_findings = {f.category for f in result.findings}
    # The headers module can fire under SECURITY_HEADERS, TRANSMISSION_HEADERS,
    # or MISCONFIG (for info-disclosure). At least one must appear.
    headers_present = (
        Category.SECURITY_HEADERS in categories_with_findings
        or Category.TRANSMISSION_HEADERS in categories_with_findings
        or Category.MISCONFIG in categories_with_findings
    )
    assert Category.PHI_LEAKAGE in categories_with_findings
    assert Category.IDOR in categories_with_findings
    assert Category.AUTH in categories_with_findings
    assert Category.TLS in categories_with_findings
    assert headers_present, (
        "expected at least one finding from the headers module "
        "(category SECURITY_HEADERS or MISCONFIG)"
    )

    assert any(f.severity == Severity.CRITICAL for f in result.findings), (
        "vulnerable app should produce at least one CRITICAL finding"
    )

    expected_modules = {"phi_leakage", "idor", "headers", "tls", "auth"}
    assert expected_modules.issubset(set(result.modules_run))

    html = HtmlReport().render(result)
    assert vulnerable_url in html, "target URL should appear in the report"
    assert html.lstrip().startswith("<!DOCTYPE html>")
