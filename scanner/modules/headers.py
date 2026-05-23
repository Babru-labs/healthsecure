"""Security response headers check.

Severity tuned for healthcare context: HSTS and Referrer-Policy are
elevated because PHI in URLs (token query params, patient IDs in path)
leaks via Referer headers and downgrade attacks far more often than in
typical e-commerce contexts.

We hit the first available endpoint and emit findings against that single
response — re-running checks against /api after seeing /'s headers would
just duplicate the same misconfiguration.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Callable, NamedTuple
from urllib.parse import urljoin

from requests import Response

from ..compliance import mapping_for
from ..models import Category, Finding, Severity
from ..utils.http_client import OutOfScopeError, SafeHttpClient


PROBE_PATHS: tuple[str, ...] = ("/", "/api/v1/health", "/api")

INFO_DISCLOSURE_HEADERS: tuple[str, ...] = (
    "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
)

HSTS_MIN_MAX_AGE = 31_536_000  # one year
OWASP_HEADERS_REF = "A05:2021"


class _HeaderSpec(NamedTuple):
    name: str
    severity: Severity
    validator: Callable[[str], bool]
    healthcare_context: str
    remediation: str
    category: Category


def _validate_hsts(value: str) -> bool:
    try:
        for part in value.split(";"):
            part = part.strip().lower()
            if part.startswith("max-age="):
                age = int(part.split("=", 1)[1])
                return age >= HSTS_MIN_MAX_AGE
        return False
    except Exception:
        return False


def _validate_csp(value: str) -> bool:
    lowered = value.lower()
    return "default-src" in lowered or "script-src" in lowered


def _validate_xcto(value: str) -> bool:
    return value.strip().lower() == "nosniff"


def _validate_xfo(value: str) -> bool:
    return value.strip().upper() in {"DENY", "SAMEORIGIN"}


def _validate_referrer(value: str) -> bool:
    return value.strip().lower() in {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    }


def _validate_permissions_policy(value: str) -> bool:
    return bool(value.strip())


_REQUIRED: tuple[_HeaderSpec, ...] = (
    _HeaderSpec(
        "Strict-Transport-Security",
        Severity.HIGH,
        _validate_hsts,
        "HSTS prevents protocol downgrade attacks that could expose PHI "
        "in transit; directly relevant to the HIPAA Transmission Security rule.",
        "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' "
        "from every HTTPS response. Consider 'preload' once stable.",
        Category.TRANSMISSION_HEADERS,
    ),
    _HeaderSpec(
        "Content-Security-Policy",
        Severity.MEDIUM,
        _validate_csp,
        "CSP limits XSS blast radius; XSS in a patient portal can exfiltrate "
        "session tokens or PHI rendered on the page.",
        "Define a strict default-src or script-src directive; iteratively "
        "tighten using report-only mode first.",
        Category.SECURITY_HEADERS,
    ),
    _HeaderSpec(
        "X-Content-Type-Options",
        Severity.LOW,
        _validate_xcto,
        "Blocks MIME-sniffing into executable content; cheap, no downside.",
        "Return 'X-Content-Type-Options: nosniff' on every response.",
        Category.SECURITY_HEADERS,
    ),
    _HeaderSpec(
        "X-Frame-Options",
        Severity.LOW,
        _validate_xfo,
        "Prevents clickjacking against authenticated UI elements like "
        "appointment booking or prescription approval.",
        "Return 'X-Frame-Options: DENY' or 'SAMEORIGIN', or set a CSP "
        "frame-ancestors directive.",
        Category.SECURITY_HEADERS,
    ),
    _HeaderSpec(
        "Referrer-Policy",
        Severity.MEDIUM,
        _validate_referrer,
        "Without a strict referrer policy, URLs like "
        "/patients/12345/labs?token=... leak to third-party domains via "
        "the Referer header — a major HIPAA concern.",
        "Set Referrer-Policy to one of: no-referrer, same-origin, "
        "strict-origin, strict-origin-when-cross-origin.",
        Category.TRANSMISSION_HEADERS,
    ),
    _HeaderSpec(
        "Permissions-Policy",
        Severity.LOW,
        _validate_permissions_policy,
        "Telehealth apps using camera/microphone/geolocation should "
        "restrict feature access via Permissions-Policy.",
        "Define an explicit Permissions-Policy enumerating allowed "
        "features and origins.",
        Category.SECURITY_HEADERS,
    ),
)


def _csp_has_frame_ancestors(csp_value: str) -> bool:
    return "frame-ancestors" in csp_value.lower()


def _safe_get(client: SafeHttpClient, url: str) -> Response | None:
    try:
        return client.get(url, allow_redirects=False)
    except OutOfScopeError:
        return None
    except Exception:
        return None


def _first_response(client: SafeHttpClient) -> Response | None:
    for path in PROBE_PATHS:
        resp = _safe_get(client, urljoin(client.base_url, path))
        if resp is not None and resp.status_code > 0:
            return resp
    return None


def _missing_finding(spec: _HeaderSpec, url: str) -> Finding:
    return Finding(
        title=f"Missing security response header: {spec.name}",
        description=(
            f"Response to {url} does not include {spec.name}. "
            f"{spec.healthcare_context}"
        ),
        severity=spec.severity,
        category=spec.category,
        location=url,
        evidence=f"{spec.name}: <not present>",
        remediation=spec.remediation,
        compliance=mapping_for(spec.category),
        cwe="CWE-693",
        owasp=OWASP_HEADERS_REF,
    )


def _weak_finding(spec: _HeaderSpec, url: str, value: str) -> Finding:
    return Finding(
        title=f"Weak {spec.name} configuration",
        description=(
            f"{spec.name} is present on {url} but the value does not meet "
            f"the recommended configuration. {spec.healthcare_context}"
        ),
        severity=Severity.LOW,
        category=spec.category,
        location=url,
        evidence=f"{spec.name}: {value}",
        remediation=spec.remediation,
        compliance=mapping_for(spec.category),
        cwe="CWE-693",
        owasp=OWASP_HEADERS_REF,
    )


def _info_disclosure_finding(header: str, url: str, value: str) -> Finding:
    return Finding(
        title=f"Information-disclosure header present: {header}",
        description=(
            f"Response advertises {header}, which typically discloses "
            f"server software or framework version and removes a step "
            f"for attackers fingerprinting the stack."
        ),
        severity=Severity.LOW,
        category=Category.MISCONFIG,
        location=url,
        evidence=f"{header}: {value}",
        remediation=(
            "Strip identifying headers at the reverse proxy or "
            "application layer. Most frameworks expose a flag to disable."
        ),
        compliance=mapping_for(Category.MISCONFIG),
        cwe="CWE-200",
        owasp=OWASP_HEADERS_REF,
    )


def scan(client: SafeHttpClient) -> Iterator[Finding]:
    """Check security response headers on the first reachable endpoint."""
    resp = _first_response(client)
    if resp is None:
        return
    url = str(resp.url)
    headers_ci: dict[str, str] = {k.lower(): v for k, v in resp.headers.items()}

    csp_value = headers_ci.get("content-security-policy", "")
    csp_covers_xfo = bool(csp_value) and _csp_has_frame_ancestors(csp_value)

    for spec in _REQUIRED:
        if spec.name == "X-Frame-Options" and csp_covers_xfo:
            continue
        value = headers_ci.get(spec.name.lower())
        if value is None:
            yield _missing_finding(spec, url)
            continue
        try:
            is_valid = spec.validator(value)
        except Exception:
            is_valid = False
        if not is_valid:
            yield _weak_finding(spec, url, value)

    for header in INFO_DISCLOSURE_HEADERS:
        if header in headers_ci:
            yield _info_disclosure_finding(header, url, headers_ci[header])
