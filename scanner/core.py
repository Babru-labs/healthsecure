"""Scan orchestrator: runs registered check modules against a ScanTarget."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable, Protocol

from .models import Finding, ScanResult, ScanTarget
from .utils.http_client import SafeHttpClient


class CheckModule(Protocol):
    name: str

    def run(self, target: ScanTarget, client: SafeHttpClient) -> list[Finding]:
        ...


CheckCallable = Callable[[ScanTarget, SafeHttpClient], list[Finding]]


class Scanner:
    def __init__(self, modules: list[CheckModule] | None = None) -> None:
        self.modules: list[CheckModule] = list(modules or [])

    def register(self, module: CheckModule) -> None:
        self.modules.append(module)

    def scan(self, target: ScanTarget) -> ScanResult:
        """Run all registered modules against ``target`` and return a ScanResult."""
        result = ScanResult(target=target)
        with SafeHttpClient(
            target.url,
            scope=target.scope or None,
            auth_token=target.auth_token,
            auth_header=target.auth_header,
        ) as client:
            for module in self.modules:
                module_name = getattr(module, "name", module.__class__.__name__)
                try:
                    findings = module.run(target, client)
                    for f in findings:
                        result.add_finding(f)
                except Exception as exc:
                    result.add_error(f"{module_name}: {exc}")
        result.completed_at = datetime.now(timezone.utc)
        return result
