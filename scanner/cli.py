"""Click-based CLI entry point for HealthSecure.

Commands:
  healthsecure scan      run a scan
  healthsecure init      write a commented healthsecure.yaml template
  healthsecure selftest  scan the bundled vulnerable target end-to-end

Exit codes (CI-friendly):
  0 — scan completed, zero findings
  1 — scan failed (network error, target unreachable, etc.)
  2 — scan completed, findings present but none critical
  3 — scan completed, at least one critical finding
"""

from __future__ import annotations

import logging
import sys
from collections import defaultdict
from pathlib import Path

import click
from rich.table import Table

from reports.html_report import HtmlReport
from reports.json_report import JsonReport

from . import __version__
from .config import (
    ConfigError,
    build_target,
    load_config,
    resolve_output_path,
    write_template,
)
from .core import _MODULES, Scanner
from .models import Category, Finding, ScanResult, ScanTarget
from .modules import auth, headers, idor, phi_leakage
from .utils.logging import configure, console, get_logger

logger = get_logger("cli")

SEVERITY_LABELS: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
SEVERITY_STYLES: dict[str, str] = {
    "critical": "#B00020 bold",
    "high":     "#E55934 bold",
    "medium":   "#F2A65A bold",
    "low":      "#4A90E2 bold",
    "info":     "#6B7280 bold",
}


def _set_log_level(verbose: bool, quiet: bool) -> None:
    if quiet:
        configure(logging.ERROR)
    elif verbose:
        configure(logging.DEBUG)
    else:
        configure(logging.INFO)


@click.group()
@click.version_option(
    __version__,
    prog_name="healthsecure",
    message="%(prog)s %(version)s",
)
def cli() -> None:
    """HealthSecure — pen-testing scanner for early-stage health startups."""


# --- scan ------------------------------------------------------------------


@cli.command()
@click.option("--config", "config_path", type=click.Path(path_type=Path),
              default=None, help="Path to healthsecure.yaml; CLI flags override.")
@click.option("--target", "target_url", default=None,
              help="Target URL to scan (required unless set in --config).")
@click.option("--auth-token", default=None, help="Bearer token or raw auth value.")
@click.option("--auth-header", default=None, help="Auth header name (default: Authorization).")
@click.option("--rate-limit", "rate_limit", type=float, default=None,
              help="Max requests per second (default: 5.0).")
@click.option("--output", type=click.Path(dir_okay=False, path_type=Path),
              default=None, help="Where to write the report.")
@click.option("--format", "fmt", type=click.Choice(["html", "json"]), default=None,
              help="Report format (default: html).")
@click.option("--scope", multiple=True, help="Allowed host (repeatable).")
@click.option("--exclude", "excluded_paths", multiple=True,
              help="Path prefix to skip (repeatable).")
@click.option("--test-user-id", "test_user_ids", multiple=True,
              help="Known test user id for IDOR seeding (repeatable).")
@click.option("--dry-run", is_flag=True,
              help="Print resolved plan; make no requests.")
@click.option("--modules", "only_modules", multiple=True,
              help="Run only the specified module(s); repeatable.")
@click.option("--verbose", is_flag=True, help="Verbose (DEBUG) logging.")
@click.option("--quiet", is_flag=True, help="Suppress all but ERROR logs.")
def scan(
    config_path: Path | None,
    target_url: str | None,
    auth_token: str | None,
    auth_header: str | None,
    rate_limit: float | None,
    output: Path | None,
    fmt: str | None,
    scope: tuple[str, ...],
    excluded_paths: tuple[str, ...],
    test_user_ids: tuple[str, ...],
    dry_run: bool,
    only_modules: tuple[str, ...],
    verbose: bool,
    quiet: bool,
) -> None:
    """Run a scan against --target (or the target from --config)."""
    _set_log_level(verbose, quiet)

    try:
        config = load_config(config_path) if config_path else {}
        target = build_target(
            config=config,
            target_url=target_url,
            auth_token=auth_token,
            auth_header=auth_header,
            rate_limit_rps=rate_limit,
            scope=list(scope) or None,
            excluded_paths=list(excluded_paths) or None,
            test_user_ids=list(test_user_ids) or None,
        )
    except ConfigError as exc:
        console.print(f"[red]Config error:[/] {exc}")
        sys.exit(1)

    only_modules_list = list(only_modules) if only_modules else config.get("modules")

    out_cfg = config.get("output", {}) if isinstance(config.get("output"), dict) else {}
    out_format = fmt or out_cfg.get("format") or "html"
    output_template = (
        str(output) if output is not None
        else out_cfg.get("path") or "./healthsecure-report.html"
    )
    output_path = resolve_output_path(output_template, target.url)

    if dry_run:
        _print_dry_run(target, only_modules_list, output_path, out_format)
        sys.exit(0)

    logger.info("Scan started against %s", target.url)
    console.print(f"[bold]Scanning[/] {target.url}")

    try:
        result, findings_by_module = _run_with_progress(target, only_modules_list)
    except Exception as exc:
        logger.error("scan failed: %r", exc)
        console.print(f"[red]Scan failed:[/] {exc}")
        sys.exit(1)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    _write_report(result, output_path, out_format)
    _print_summary(result, findings_by_module)
    console.print(f"\nReport: [bold]{output_path}[/]")

    counts = result.counts()
    total = sum(counts.values())
    sev_breakdown = (
        f"{counts.get('critical', 0)} critical / "
        f"{counts.get('high', 0)} high / "
        f"{counts.get('medium', 0)} medium / "
        f"{counts.get('low', 0)} low / "
        f"{counts.get('info', 0)} info"
    )
    logger.info("Scan complete: %d findings (%s)", total, sev_breakdown)
    logger.info("Report written to %s", output_path)

    crit = counts.get("critical", 0)

    if crit > 0:
        console.print(
            f"\n[red]{crit} critical finding(s) detected.[/] Review the report:"
        )
        console.print(f"  open {output_path}")
        sys.exit(3)
    if total > 0:
        sys.exit(2)
    sys.exit(0)


# --- init ------------------------------------------------------------------


@cli.command("init")
@click.option(
    "--path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=Path("healthsecure.yaml"),
    show_default=True,
    help="Where to write the template.",
)
def init_cmd(path: Path) -> None:
    """Write a commented healthsecure.yaml template in the current directory."""
    _set_log_level(verbose=False, quiet=False)
    try:
        written = write_template(path)
    except ConfigError as exc:
        console.print(f"[yellow]{exc}[/]")
        sys.exit(1)
    console.print(f"[green]Created[/] {written}")
    console.print("Edit it, then run: [bold]healthsecure scan --config[/] " f"{written}")


# --- selftest --------------------------------------------------------------


@cli.command("selftest")
@click.option("--verbose", is_flag=True, help="Verbose (DEBUG) logging.")
@click.option("--quiet", is_flag=True, help="Suppress all but ERROR logs.")
def selftest_cmd(verbose: bool, quiet: bool) -> None:
    """Scan the bundled vulnerable target end-to-end. Exits 0 on PASS, 1 on FAIL."""
    _set_log_level(verbose, quiet)

    # Defer import: flask comes from the optional [selftest] extra. If it
    # isn't installed, give the user a one-line install hint and exit 2.
    try:
        import flask  # noqa: F401
    except ImportError:
        console.print(
            "[red]selftest requires the optional 'selftest' extra.[/] "
            "Install with:"
        )
        # rich.markup would otherwise consume the [selftest] bracket as a
        # style tag; escape it with the backslash form rich understands.
        console.print(r"  [bold]pip install 'healthsecure\[selftest]'[/]")
        sys.exit(2)

    from ._demo_target import vulnerable_app_server

    expected_categories: dict[str, tuple[Category, ...]] = {
        "phi_leakage": (Category.PHI_LEAKAGE,),
        "idor": (Category.IDOR,),
        "headers": (
            Category.SECURITY_HEADERS,
            Category.TRANSMISSION_HEADERS,
            Category.MISCONFIG,
        ),
        "tls": (Category.TLS,),
        "auth": (Category.AUTH,),
    }

    console.print("[bold]Starting bundled vulnerable target...[/]")
    with vulnerable_app_server() as url:
        console.print(f"  → {url}")
        target = ScanTarget(url=url, test_user_ids=["1"], rate_limit_rps=0)
        result, findings_by_module = _run_with_progress(target, only_modules_list=None)

    cats_found = {f.category for f in result.findings}
    missing_modules = [
        name for name, cats in expected_categories.items()
        if not any(c in cats_found for c in cats)
    ]

    _print_summary(result, findings_by_module)

    if missing_modules or result.errors:
        console.print("\n[red bold]FAIL[/]")
        if missing_modules:
            console.print(f"  Modules with no findings: {missing_modules}")
        if result.errors:
            console.print(f"  Scan errors: {result.errors}")
        sys.exit(1)

    console.print(
        f"\n[green bold]PASS[/] — {len(result.findings)} findings across "
        f"{len(result.modules_run)} modules"
    )
    sys.exit(0)


# --- shared helpers --------------------------------------------------------


def _write_report(result: ScanResult, output: Path, fmt: str) -> None:
    if fmt == "html":
        HtmlReport().write(result, output)
    else:
        JsonReport().write(result, output)


def _run_with_progress(
    target: ScanTarget,
    only_modules_list: list[str] | None,
) -> tuple[ScanResult, dict[str, list[Finding]]]:
    from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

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
            logger.debug("module %s starting", name)

        def on_finding(name: str, finding: Finding) -> None:
            findings_by_module[name].append(finding)
            n = len(findings_by_module[name])
            progress.update(tasks[name], description=f"{name}: {n} finding(s) so far")
            logger.debug("finding %s severity=%s title=%s",
                         name, finding.severity.label, finding.title)

        def on_end(name: str, count: int) -> None:
            label = f"{name}: {count} finding(s)" if count else f"{name}: clean"
            progress.update(tasks[name], description=label, completed=1)
            logger.debug("module %s complete findings=%d", name, count)

        result = Scanner().scan(
            target,
            only_modules=only_modules_list,
            on_module_start=on_start,
            on_finding=on_finding,
            on_module_end=on_end,
        )

    if result.errors:
        for err in result.errors:
            logger.warning("module error: %s", err)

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


def _print_dry_run(
    target: ScanTarget,
    only_modules_list: list[str] | None,
    output_path: Path,
    out_format: str,
) -> None:
    console.print(f"[bold]Target:[/] {target.url}")
    console.print(
        f"  rate_limit={target.rate_limit_rps} rps "
        f"scope={target.scope or '(target host only)'}"
    )
    console.print(f"[bold]Output:[/] {output_path} ({out_format})\n")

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
