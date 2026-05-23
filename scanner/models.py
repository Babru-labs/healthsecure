"""Core data models for HealthSecure scans."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(Enum):
    CRITICAL = ("critical", 5)
    HIGH = ("high", 4)
    MEDIUM = ("medium", 3)
    LOW = ("low", 2)
    INFO = ("info", 1)

    def __init__(self, label: str, score: int) -> None:
        self.label = label
        self.score = score

    def __lt__(self, other: "Severity") -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.score < other.score


class Category(Enum):
    PHI_LEAKAGE = "phi_leakage"
    IDOR = "idor"
    AUTH = "auth"
    AUTHZ = "authz"
    INJECTION = "injection"
    XSS = "xss"
    SECURITY_HEADERS = "security_headers"
    TRANSMISSION_HEADERS = "transmission_headers"
    TLS = "tls"
    CRYPTO = "crypto"
    LOGGING = "logging"
    MISCONFIG = "misconfig"
    SSRF = "ssrf"
    OPEN_REDIRECT = "open_redirect"


@dataclass
class ComplianceMapping:
    hipaa: list[str] = field(default_factory=list)
    gdpr: list[str] = field(default_factory=list)
    hitrust: list[str] = field(default_factory=list)
    dpdp: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, list[str]]:
        return {
            "hipaa": list(self.hipaa),
            "gdpr": list(self.gdpr),
            "hitrust": list(self.hitrust),
            "dpdp": list(self.dpdp),
        }


@dataclass
class Finding:
    title: str
    description: str
    severity: Severity
    category: Category
    location: str
    evidence: str = ""
    remediation: str = ""
    compliance: ComplianceMapping = field(default_factory=ComplianceMapping)
    cwe: str = ""
    owasp: str = ""
    references: list[str] = field(default_factory=list)
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    discovered_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.label,
            "severity_score": self.severity.score,
            "category": self.category.value,
            "location": self.location,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "compliance": self.compliance.to_dict(),
            "cwe": self.cwe,
            "owasp": self.owasp,
            "references": list(self.references),
            "discovered_at": self.discovered_at.isoformat(),
        }


@dataclass
class ScanTarget:
    url: str
    auth_token: str | None = None
    auth_header: str = "Authorization"
    scope: list[str] = field(default_factory=list)
    excluded_paths: list[str] = field(default_factory=list)
    test_user_ids: list[str] = field(default_factory=list)
    rate_limit_rps: float = 5.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "auth_header": self.auth_header,
            "scope": list(self.scope),
            "excluded_paths": list(self.excluded_paths),
            "test_user_ids": list(self.test_user_ids),
            "rate_limit_rps": self.rate_limit_rps,
        }


@dataclass
class ScanResult:
    target: ScanTarget
    findings: list[Finding] = field(default_factory=list)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime | None = None
    errors: list[str] = field(default_factory=list)
    modules_run: list[str] = field(default_factory=list)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def add_error(self, error: str) -> None:
        self.errors.append(error)

    def by_severity(self) -> dict[str, list[Finding]]:
        buckets: dict[str, list[Finding]] = {s.label: [] for s in Severity}
        for f in self.findings:
            buckets[f.severity.label].append(f)
        return buckets

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: f.severity.score, reverse=True)

    def counts(self) -> dict[str, int]:
        return {label: len(items) for label, items in self.by_severity().items()}

    def duration_seconds(self) -> float | None:
        if self.completed_at is None:
            return None
        return (self.completed_at - self.started_at).total_seconds()

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target.to_dict(),
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "duration_seconds": self.duration_seconds(),
            "modules_run": list(self.modules_run),
            "counts": self.counts(),
            "errors": list(self.errors),
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
