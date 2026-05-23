"""Tests for reports.html_report rendering."""

from __future__ import annotations

from datetime import datetime, timezone

from reports.html_report import HtmlReport
from scanner.compliance import mapping_for
from scanner.models import (
    Category,
    Finding,
    ScanResult,
    ScanTarget,
    Severity,
)


def _make_finding(severity: Severity, category: Category) -> Finding:
    return Finding(
        title=f"Demo {severity.label} finding",
        description="Demo description for testing report rendering.",
        severity=severity,
        category=category,
        location="http://example.test/demo",
        evidence="GET /demo -> 200 (specific-evidence-marker)",
        remediation="Demo remediation step.",
        compliance=mapping_for(category),
        cwe="CWE-000",
        owasp="A00:2021",
    )


def test_html_report_renders_all_severities() -> None:
    target = ScanTarget(url="http://example.test")
    severity_categories = [
        (Severity.CRITICAL, Category.PHI_LEAKAGE),
        (Severity.HIGH, Category.AUTH),
        (Severity.MEDIUM, Category.TLS),
        (Severity.LOW, Category.SECURITY_HEADERS),
        (Severity.INFO, Category.LOGGING),
    ]
    findings = [_make_finding(s, c) for s, c in severity_categories]
    result = ScanResult(
        target=target,
        findings=findings,
        completed_at=datetime.now(timezone.utc),
        modules_run=["phi_leakage", "auth", "tls", "headers", "logging"],
    )

    html = HtmlReport().render(result)

    # Severity pill text present for each level
    lowered = html.lower()
    for label in ("critical", "high", "medium", "low", "info"):
        assert label in lowered, f"severity label {label!r} missing from HTML"

    # Evidence block carries the marker we injected
    assert "specific-evidence-marker" in html

    # At least one specific compliance citation from a finding appears
    expected_phi_citations = mapping_for(Category.PHI_LEAKAGE).hipaa
    assert any(c in html for c in expected_phi_citations), (
        "expected one of the PHI_LEAKAGE HIPAA citations to appear in HTML"
    )


def test_html_report_starts_with_doctype() -> None:
    """Output must be a single valid HTML file."""
    target = ScanTarget(url="http://example.test")
    result = ScanResult(
        target=target,
        completed_at=datetime.now(timezone.utc),
    )
    html = HtmlReport().render(result)
    assert html.lstrip().startswith("<!DOCTYPE html>")


def test_html_report_includes_target_url_and_version() -> None:
    target = ScanTarget(url="http://example.test/api")
    result = ScanResult(
        target=target,
        completed_at=datetime.now(timezone.utc),
    )
    html = HtmlReport().render(result)
    assert "http://example.test/api" in html
    # Footer brands the report; version comes from scanner.__version__
    from scanner import __version__
    assert __version__ in html


def test_html_report_groups_findings_by_severity() -> None:
    """Findings appear under their severity section heading."""
    target = ScanTarget(url="http://example.test")
    findings = [
        _make_finding(Severity.CRITICAL, Category.PHI_LEAKAGE),
        _make_finding(Severity.LOW, Category.SECURITY_HEADERS),
    ]
    result = ScanResult(
        target=target,
        findings=findings,
        completed_at=datetime.now(timezone.utc),
    )
    html = HtmlReport().render(result)
    # Section heading "critical (1)" and "low (1)" appear before the
    # respective findings — the template emits "{label} ({count})".
    assert "critical (1)" in html.lower()
    assert "low (1)" in html.lower()
