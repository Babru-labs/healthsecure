"""YAML config-file loading and CLI/config merging.

Config-driven scans let teams version their scan profile in a repo and run
the same target/auth/scope from CI without long CLI invocations. The CLI
loads the file when ``--config`` is passed, then merges in any explicit
CLI flags (CLI wins).

``${VAR}`` references anywhere in a string value are interpolated from
``os.environ`` at load time. A missing variable raises :class:`ConfigError`
rather than silently producing an empty string.
"""

from __future__ import annotations

import os
import re
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from .models import ScanTarget

_ENV_RE = re.compile(r"\$\{([A-Z_][A-Z0-9_]*)\}")


CONFIG_TEMPLATE: str = """\
# HealthSecure config — load with: healthsecure scan --config healthsecure.yaml
#
# CLI flags override values set here. ${VAR} references are interpolated
# from the environment at load time; missing variables raise an error.

target: https://api.example-health.com

# Bearer token (or raw header value) and header name.
# auth_token: ${HEALTHSECURE_TOKEN}
# auth_header: Authorization

# Politeness — lower for production, raise for staging.
rate_limit_rps: 3.0

# Authorized hosts. Out-of-scope hosts are refused at the HTTP client layer.
scope:
  - api.example-health.com

# Path prefixes to skip entirely.
excluded_paths: []

# Known test user IDs the scanner can use as IDOR seeds.
test_user_ids: []

# Modules to run. Omit to run all.
# modules:
#   - phi_leakage
#   - idor
#   - headers
#   - tls
#   - auth

# Report destination. {date} and {target_host} are substituted at write time.
output:
  format: html
  path: ./reports/{date}-{target_host}.html
"""


class ConfigError(Exception):
    """Raised when a config file is malformed or references an unset env var."""


def _interpolate(value: Any) -> Any:
    if isinstance(value, str):
        def replace(match: re.Match[str]) -> str:
            var = match.group(1)
            try:
                return os.environ[var]
            except KeyError as exc:
                raise ConfigError(
                    f"Environment variable ${{{var}}} referenced in config "
                    f"but not set"
                ) from exc
        return _ENV_RE.sub(replace, value)
    if isinstance(value, list):
        return [_interpolate(v) for v in value]
    if isinstance(value, dict):
        return {k: _interpolate(v) for k, v in value.items()}
    return value


def load_config(path: str | Path) -> dict[str, Any]:
    """Load a YAML config file and interpolate ``${VAR}`` references."""
    p = Path(path)
    try:
        raw = yaml.safe_load(p.read_text()) or {}
    except FileNotFoundError as exc:
        raise ConfigError(f"Config file not found: {p}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {p}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"Config root must be a mapping, got {type(raw).__name__}")
    return _interpolate(raw)


def build_target(
    *,
    config: dict[str, Any] | None,
    target_url: str | None,
    auth_token: str | None,
    auth_header: str | None,
    rate_limit_rps: float | None,
    scope: list[str] | None,
    excluded_paths: list[str] | None,
    test_user_ids: list[str] | None,
) -> ScanTarget:
    """Merge CLI args (``None`` = unspecified) with a config dict.

    CLI args take precedence; the config fills missing values; literal
    defaults fill anything still missing. Raises :class:`ConfigError` if
    ``target`` is provided by neither source.
    """
    cfg = config or {}

    final_url = target_url or cfg.get("target")
    if not final_url:
        raise ConfigError(
            "'target' must be specified via --target or in the config file"
        )

    final_token = auth_token if auth_token is not None else cfg.get("auth_token")
    # Intentional: empty-string --auth-header falls through to config or
    # default. Passing an empty header name is meaningless; treating it as
    # "use default" is the friendliest behavior.
    final_header = auth_header or cfg.get("auth_header") or "Authorization"
    final_rate = (
        rate_limit_rps if rate_limit_rps is not None
        else float(cfg.get("rate_limit_rps", 5.0))
    )
    final_scope = list(scope) if scope else list(cfg.get("scope") or [])
    final_excluded = (
        list(excluded_paths) if excluded_paths else list(cfg.get("excluded_paths") or [])
    )
    raw_test_users = test_user_ids if test_user_ids else (cfg.get("test_user_ids") or [])
    final_test_users = [str(x) for x in raw_test_users]

    return ScanTarget(
        url=final_url,
        auth_token=final_token,
        auth_header=final_header,
        scope=final_scope,
        excluded_paths=final_excluded,
        test_user_ids=final_test_users,
        rate_limit_rps=float(final_rate),
    )


def resolve_output_path(template: str, target_url: str) -> Path:
    """Substitute ``{date}`` and ``{target_host}`` in an output path template."""
    host = urlparse(target_url).hostname or "target"
    try:
        return Path(template.format(date=date.today().isoformat(), target_host=host))
    except (KeyError, IndexError) as exc:
        raise ConfigError(f"Unknown placeholder in output path {template!r}: {exc}") from exc


def write_template(path: str | Path) -> Path:
    """Write a commented config template to ``path``. Refuses to overwrite."""
    p = Path(path)
    if p.exists():
        raise ConfigError(f"{p} already exists; refusing to overwrite")
    p.write_text(CONFIG_TEMPLATE)
    return p
