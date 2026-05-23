"""Scan orchestrator: runs every registered check module against a target.

To add a new module: import it below, append a ``(name, module)`` entry to
``_MODULES``. If the module's ``scan`` signature names a kwarg that exists
as an attribute on :class:`ScanTarget`, the value is forwarded automatically
— no plumbing in this file required.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from datetime import datetime, timezone
from types import ModuleType
from typing import Any

from .models import Finding, ScanResult, ScanTarget
from .modules import auth, headers, idor, phi_leakage, tls
from .utils.http_client import SafeHttpClient


_MODULES: list[tuple[str, ModuleType]] = [
    ("phi_leakage", phi_leakage),
    ("idor", idor),
    ("headers", headers),
    ("tls", tls),
    ("auth", auth),
]


ModuleStartCb = Callable[[str], None]
FindingCb = Callable[[str, Finding], None]
ModuleEndCb = Callable[[str, int], None]


def _kwargs_for(module: ModuleType, target: ScanTarget) -> dict[str, Any]:
    """Build kwargs for ``module.scan`` by matching its params to target attrs.

    ``client`` is excluded — it's passed positionally by the caller. Any
    other parameter name that exists as an attribute on ``target`` is
    forwarded; unknown parameters keep their defaults.
    """
    sig = inspect.signature(module.scan)
    kwargs: dict[str, Any] = {}
    for name in sig.parameters:
        if name == "client":
            continue
        if hasattr(target, name):
            kwargs[name] = getattr(target, name)
    return kwargs


def _select_modules(only: list[str] | None) -> list[tuple[str, ModuleType]]:
    if not only:
        return list(_MODULES)
    allowed = set(only)
    return [(n, m) for (n, m) in _MODULES if n in allowed]


class Scanner:
    """Runs all registered check modules against a target."""

    def scan(
        self,
        target: ScanTarget,
        *,
        only_modules: list[str] | None = None,
        on_module_start: ModuleStartCb | None = None,
        on_finding: FindingCb | None = None,
        on_module_end: ModuleEndCb | None = None,
    ) -> ScanResult:
        """Execute every registered (or selected) module, isolating per-module failures.

        Optional callbacks let the caller observe module lifecycle and
        per-finding emission without scraping ``result.findings`` after the
        fact — used by the CLI for live progress display.
        """
        result = ScanResult(target=target)
        modules_to_run = _select_modules(only_modules)

        with SafeHttpClient(
            target.url,
            scope=target.scope or None,
            auth_token=target.auth_token,
            auth_header=target.auth_header,
            rate_limit_rps=target.rate_limit_rps,
        ) as client:
            for module_name, module in modules_to_run:
                result.modules_run.append(module_name)
                if on_module_start is not None:
                    on_module_start(module_name)
                module_count = 0
                try:
                    kwargs = _kwargs_for(module, target)
                    for finding in module.scan(client, **kwargs):
                        result.add_finding(finding)
                        module_count += 1
                        if on_finding is not None:
                            on_finding(module_name, finding)
                except Exception as exc:
                    result.add_error(f"{module_name}: {exc!r}")
                if on_module_end is not None:
                    on_module_end(module_name, module_count)

        result.completed_at = datetime.now(timezone.utc)
        return result
