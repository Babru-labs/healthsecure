"""HTML report generator.

Renders a single self-contained HTML file (inline CSS, no external assets).
Layout is audit-style — neutral palette, severity color only on the pills,
print-friendly so the report works as a PDF when printed.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from scanner import __version__
from scanner.models import ComplianceMapping, Finding, ScanResult, Severity


SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

_TEMPLATE_DIR = Path(__file__).parent / "templates"


def _format_duration(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    if seconds < 60:
        return f"{seconds:.2f} s"
    minutes, sec = divmod(int(seconds), 60)
    return f"{minutes}m {sec:02d}s"


def _unique_compliance_counts(findings: list[Finding]) -> dict[str, int]:
    buckets: dict[str, set[str]] = {
        "hipaa": set(),
        "gdpr": set(),
        "hitrust": set(),
        "dpdp": set(),
    }
    for f in findings:
        c: ComplianceMapping = f.compliance
        buckets["hipaa"].update(c.hipaa)
        buckets["gdpr"].update(c.gdpr)
        buckets["hitrust"].update(c.hitrust)
        buckets["dpdp"].update(c.dpdp)
    return {k: len(v) for k, v in buckets.items()}


def _group_by_severity(findings: list[Finding]) -> dict[str, list[Finding]]:
    groups: dict[str, list[Finding]] = {label: [] for label in SEVERITY_ORDER}
    for f in findings:
        groups.setdefault(f.severity.label, []).append(f)
    return groups


def _scan_id(result: ScanResult) -> str:
    return result.started_at.strftime("HS-%Y%m%d-%H%M%S")


class HtmlReport:
    """Render a ScanResult to a printable HTML report."""

    def __init__(self) -> None:
        self.env = Environment(
            loader=FileSystemLoader(_TEMPLATE_DIR),
            autoescape=select_autoescape(["html", "j2"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self.template = self.env.get_template("report.html.j2")

    def _context(self, result: ScanResult) -> dict[str, Any]:
        return {
            "result": result,
            "scan_id": _scan_id(result),
            "version": __version__,
            "severity_order": list(SEVERITY_ORDER),
            "findings_by_severity": _group_by_severity(result.findings),
            "compliance_counts": _unique_compliance_counts(result.findings),
            "duration_text": _format_duration(result.duration_seconds()),
        }

    def render(self, result: ScanResult) -> str:
        """Return the report as a string of HTML."""
        return self.template.render(**self._context(result))

    def write(self, result: ScanResult, path: str | Path) -> Path:
        """Render the report and write it to ``path``. Returns the path."""
        out = Path(path)
        out.write_text(self.render(result))
        return out
