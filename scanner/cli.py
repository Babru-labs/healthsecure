"""Click-based CLI entry point for HealthSecure."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from . import __version__
from .core import Scanner
from .models import ScanTarget


console = Console()


@click.group()
@click.version_option(__version__, prog_name="healthsecure")
def cli() -> None:
    """HealthSecure — pen-testing scanner for early-stage health startups."""


@cli.command()
@click.argument("url")
@click.option("--auth-token", default=None, help="Bearer token or raw auth value.")
@click.option("--auth-header", default="Authorization", show_default=True)
@click.option(
    "--scope",
    multiple=True,
    help="Allowed host (repeatable). Defaults to the target host.",
)
@click.option(
    "--exclude",
    "excluded_paths",
    multiple=True,
    help="Path prefix to skip (repeatable).",
)
@click.option(
    "--test-user",
    "test_user_ids",
    multiple=True,
    help="Known test user id, used for IDOR/authz checks (repeatable).",
)
@click.option(
    "--json-out",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Write JSON report to this path.",
)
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
def scan(
    url: str,
    auth_token: str | None,
    auth_header: str,
    scope: tuple[str, ...],
    excluded_paths: tuple[str, ...],
    test_user_ids: tuple[str, ...],
    json_out: Path | None,
    rate_limit: float,
) -> None:
    """Run a scan against URL."""
    target = ScanTarget(
        url=url,
        auth_token=auth_token,
        auth_header=auth_header,
        scope=list(scope),
        excluded_paths=list(excluded_paths),
        test_user_ids=list(test_user_ids),
        rate_limit_rps=rate_limit,
    )
    scanner = Scanner()
    console.print(f"[bold]Scanning[/bold] {url}")
    result = scanner.scan(target)

    table = Table(title="Findings by severity")
    table.add_column("Severity")
    table.add_column("Count", justify="right")
    for label, count in result.counts().items():
        table.add_row(label, str(count))
    console.print(table)

    if result.errors:
        console.print("[yellow]Errors:[/yellow]")
        for err in result.errors:
            console.print(f"  - {err}")

    if json_out:
        json_out.write_text(json.dumps(result.to_dict(), indent=2))
        console.print(f"[green]Wrote JSON report:[/green] {json_out}")

    if result.counts().get("critical", 0) > 0:
        sys.exit(2)


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
