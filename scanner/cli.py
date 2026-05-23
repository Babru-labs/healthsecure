"""Click-based CLI entry point for HealthSecure.

Exit codes (CI-friendly):
  0 — scan completed, zero findings
  1 — scan failed (network error, target unreachable, etc.)
  2 — scan completed, findings present but none critical
  3 — scan completed, at least one critical finding
"""

from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path
from typing import Iterable

import click
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from reports.html_report import HtmlReport
from reports.json_report import JsonReport

from . import __version__
from .core import _MODULES, Scanner
from .models import Finding, ScanResult, ScanTarget
from .modules import auth, headers, idor, phi_leakage, tls


console = Console()

SEVERITY_LABELS: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
SEVERITY_STYLES: dict[str, str] = {
    "critical": "#B00020 bold",
    "high":     "#E55934 bold",
    "medium":   "#F2A65A bold",
    "low":      "#4A90E2 bold",
    "info":     "#6B7280 bold",
}


@click.group()
@click.version_option(__version__, prog_name="healthsecure")
def cli() -> None:
    """HealthSecure — pen-testing scanner for early-stage health startups."""


@cli.command()
@click.option("--target", "target_url", required=True, help="Target URL to scan.")
@click.option("--auth-token", default=None, help="Bearer token or raw auth value.")
@click.option("--auth-header", default="Authorization", show_default=True)
@click.option(
    "--rate-limit",
    type=float,
    default=5.0,
    show_default=True,
    help=(
        "Maximum requests per second per target (default: 5.0). "
        "Lower this for production systems."
    ),
)
@click.option(
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    default=Path("./healthsecure-report.html"),
    show_default=True,
    help="Where to write the report.",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["html", "json"]),
    default="html",
    show_default=True,
    help="Report format.",
)
@click.option("--scope", multiple=True, help="Allowed host (repeatable).")
@click.option(
    "--exclude",
    "excluded_paths",
    multiple=True,
    help="Path prefix to skip (repeatable).",
)
@click.option(
    "--test-user-id",
    "test_user_ids",
    multiple=True,
    help="Known test user id for IDOR seeding (repeatable).",
)
@click.option(
    "--dry-run",
    is_flag=True,
    help="List modules and planned probes; makes no requests.",
)
@click.option(
    "--modules",
    "only_modules",
    multiple=True,
    help="Run only the specified module(s); repeatable.",
)
def scan(
    target_url: str,
    auth_token: str | None,
    auth_header: str,
    rate_limit: float,
    output: Path,
    fmt: str,
    scope: tuple[str, ...],
    excluded_paths: tuple[str, ...],
    test_user_ids: tuple[str, ...],
    dry_run: bool,
    only_modules: tuple[str, ...],
) -> None:
    """Run a scan against --target."""
    only_modules_list: list[str] | None = list(only_modules) if only_modules else None

    if dry_run:
        _print_dry_run(only_modules_list)
        sys.exit(0)

    target = ScanTarget(
        url=target_url,
        auth_token=auth_token,
        auth_header=auth_header,
        scope=list(scope),
        excluded_paths=list(excluded_paths),
        test_user_ids=list(test_user_ids),
        rate_limit_rps=rate_limit,
    )

    console.print(f"[bold]Scanning[/] {target_url}")

    try:
        result, findings_by_module = _run_with_progress(target, only_modules_list)
    except Exception as exc:
        console.print(f"[red]Scan failed:[/] {exc}")
        sys.exit(1)

    _write_report(result, output, fmt)
    _print_summary(result, findings_by_module)
    console.print(f"\nReport: [bold]{output}[/]")

    counts = result.counts()
    crit = counts.get("critical", 0)
    total = sum(counts.values())

    if crit > 0:
        console.print(
            f"\n[red]{crit} critical finding(s) detected.[/] Review the report:"
        )
        console.print(f"  open {output}")
        sys.exit(3)
    if total > 0:
        sys.exit(2)
    sys.exit(0)


def _write_report(result: ScanResult, output: Path, fmt: str) -> None:
    if fmt == "html":
        HtmlReport().write(result, output)
    else:
        JsonReport().write(result, output)


def _run_with_progress(
    target: ScanTarget,
    only_modules_list: list[str] | None,
) -> tuple[ScanResult, dict[str, list[Finding]]]:
    modules_to_run = _MODULES
    if only_modules_list:
        allowed = set(only_modules_list)
        modules_to_run = [(n, m) for (n, m) in _MODULES if n in allowed]

    findings_by_module: dict[str, list[Finding]] = defaultdict(list)

    with Progress(
        SpinnerColumn(),
        TextColumn("{task.description}"),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    ) as progress:
        tasks = {
            name: progress.add_task(f"{name}: waiting", total=1)
            for name, _ in modules_to_run
        }

        def on_start(name: str) -> None:
            progress.update(tasks[name], description=f"{name}: scanning…")

        def on_finding(name: str, finding: Finding) -> None:
            findings_by_module[name].append(finding)
            n = len(findings_by_module[name])
            progress.update(
                tasks[name],
                description=f"{name}: {n} finding(s) so far",
            )

        def on_end(name: str, count: int) -> None:
            label = (
                f"{name}: {count} finding(s)" if count else f"{name}: clean"
            )
            progress.update(tasks[name], description=label, completed=1)

        result = Scanner().scan(
            target,
            only_modules=only_modules_list,
            on_module_start=on_start,
            on_finding=on_finding,
            on_module_end=on_end,
        )

    return result, dict(findings_by_module)


def _print_summary(
    result: ScanResult,
    findings_by_module: dict[str, list[Finding]],
) -> None:
    table = Table(title="Scan results", title_style="bold")
    table.add_column("Module", style="bold")
    table.add_column("Findings", justify="right")
    for label in SEVERITY_LABELS:
        table.add_column(label.capitalize(), justify="right", style=SEVERITY_STYLES[label])

    totals = {label: 0 for label in SEVERITY_LABELS}

    for name in result.modules_run:
        findings = findings_by_module.get(name, [])
        per_sev = {label: 0 for label in SEVERITY_LABELS}
        for f in findings:
            per_sev[f.severity.label] += 1
            totals[f.severity.label] += 1
        table.add_row(
            name,
            str(len(findings)),
            *[str(per_sev[label]) for label in SEVERITY_LABELS],
        )

    table.add_section()
    table.add_row(
        "TOTAL",
        str(sum(totals.values())),
        *[str(totals[label]) for label in SEVERITY_LABELS],
        style="bold",
    )

    console.print(table)
    if result.errors:
        console.print("\n[yellow]Scan errors:[/]")
        for err in result.errors:
            console.print(f"  - {err}")


def _print_dry_run(only_modules_list: list[str] | None) -> None:
    modules_to_show = _MODULES
    if only_modules_list:
        allowed = set(only_modules_list)
        modules_to_show = [(n, m) for (n, m) in _MODULES if n in allowed]

    probe_descriptions: dict[str, str] = {
        "phi_leakage": (
            f"{len(phi_leakage.PUBLIC_ENDPOINTS)} public endpoints + "
            f"{len(phi_leakage.ERROR_PROBES)} error probes + 1 root header check"
        ),
        "idor": (
            f"{len(idor.HEALTHCARE_RESOURCES)} healthcare resources × "
            f"{len(idor.URL_TEMPLATES)} URL templates "
            f"(seeds: target.test_user_ids or {list(idor.DEFAULT_SEED_IDS)})"
        ),
        "headers": (
            f"first reachable path of: {', '.join(headers.PROBE_PATHS)}"
        ),
        "tls": "raw TLS handshake on host:port (cert + protocol probes)",
        "auth": (
            f"{len(auth.UNAUTH_PROBE_PATHS)} unauth paths + "
            f"{len(auth.LOGIN_PROBE_PATHS)} login paths × "
            f"{auth.LOGIN_PROBE_ATTEMPTS} attempts (capped)"
        ),
    }

    table = Table(title="Dry run — modules and planned probes", title_style="bold")
    table.add_column("Module", style="bold")
    table.add_column("Probes")
    for name, _module in modules_to_show:
        table.add_row(name, probe_descriptions.get(name, "(unknown probes)"))
    console.print(table)
    console.print("\n[dim]No HTTP requests will be made.[/]")


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
