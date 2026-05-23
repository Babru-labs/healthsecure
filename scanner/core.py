"""Scan orchestrator: runs every registered check module against a target.

To add a new module: import it below, append a ``(name, module)`` entry to
``_MODULES``. If the module's ``scan`` signature names a kwarg that exists
as an attribute on :class:`ScanTarget`, the value is forwarded
automatically — no plumbing in this file required.
"""

from __future__ import annotations

import inspect
from datetime import datetime, timezone
from types import ModuleType
from typing import Any

from .models import ScanResult, ScanTarget
from .modules import auth, headers, idor, phi_leakage, tls
from .utils.http_client import SafeHttpClient


_MODULES: list[tuple[str, ModuleType]] = [
    ("phi_leakage", phi_leakage),
    ("idor", idor),
    ("headers", headers),
    ("tls", tls),
    ("auth", auth),
]


def _kwargs_for(module: ModuleType, target: ScanTarget) -> dict[str, Any]:
    """Build kwargs for ``module.scan`` by matching its params to target attrs.

    ``client`` is excluded — it's passed positionally by the caller. Any
    other parameter name that exists as an attribute on ``target`` is
    forwarded; unknown parameters are left to their defaults.
    """
    sig = inspect.signature(module.scan)
    kwargs: dict[str, Any] = {}
    for name in sig.parameters:
        if name == "client":
            continue
        if hasattr(target, name):
            kwargs[name] = getattr(target, name)
    return kwargs


class Scanner:
    """Runs all registered check modules against a target."""

    def scan(self, target: ScanTarget) -> ScanResult:
        """Execute every registered module, isolating per-module failures."""
        result = ScanResult(target=target)
        with SafeHttpClient(
            target.url,
            scope=target.scope or None,
            auth_token=target.auth_token,
            auth_header=target.auth_header,
            rate_limit_rps=target.rate_limit_rps,
        ) as client:
            for module_name, module in _MODULES:
                result.modules_run.append(module_name)
                try:
                    kwargs = _kwargs_for(module, target)
                    for finding in module.scan(client, **kwargs):
                        result.add_finding(finding)
                except Exception as exc:
                    result.add_error(f"{module_name}: {exc!r}")
        result.completed_at = datetime.now(timezone.utc)
        return result
