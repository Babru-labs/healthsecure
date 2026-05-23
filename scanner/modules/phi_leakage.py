"""PHI leakage check — detects Protected Health Information appearing
in places it should not: unauthenticated endpoints, error responses, and
response headers.

Why this module is the differentiator: a single PHI value returned to an
unauthenticated caller is potentially a HIPAA-reportable breach
(45 CFR 164.402). For an early-stage health startup, that one finding is
worth more than every generic web-vulnerability check combined. The
module errs on the side of flagging — the cost of a missed PHI leak vastly
outweighs a false positive the developer can dismiss.

Patterns intentionally cover a high-signal subset of HIPAA's 18 identifiers
plus India-specific (Aadhaar) and payment-card data, since health apps
routinely process all three together.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import NamedTuple
from urllib.parse import urljoin

from requests import Response

from ..compliance import mapping_for
from ..models import Category, Finding, Severity
from ..utils.http_client import OutOfScopeError, SafeHttpClient


MAX_HITS_PER_RESPONSE = 10
CONTEXT_WINDOW = 40
OWASP_REF = "A01:2021"

HEALTHCARE_KEYWORDS: tuple[str, ...] = (
    "diagnosis", "prescription", "medication", "lab_result", "lab result",
    "patient_name", "patient name", "patient_id", "treatment", "symptom",
    "allergy", "dosage", "prescriber", "encounter", "visit_note",
    "clinical_note", "icd", "cpt",
)

PUBLIC_ENDPOINTS: tuple[str, ...] = (
    "/", "/health", "/healthz", "/ready", "/readyz", "/status", "/ping",
    "/metrics", "/version", "/api", "/api/v1", "/docs", "/swagger",
    "/openapi.json", "/robots.txt", "/.well-known/security.txt",
)

ERROR_PROBES: tuple[str, ...] = (
    "/api/v1/patients/999999999",
    "/api/v1/users/abc",
    "/api/patients?id=' OR '1'='1",
    "/api/v1/nonexistent-resource",
)

SUSPICIOUS_HEADERS: frozenset[str] = frozenset({
    "x-user-email", "x-user-phone", "x-user-ssn", "x-patient-id",
    "x-patient-email", "x-patient-name", "x-mrn", "x-member-id",
    "x-policy-id", "x-dob",
})


class _Hit(NamedTuple):
    phi_type: str
    raw: str


_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EMAIL = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
# Phone: requires at least one separator (space, dash, dot, or parens).
# This prevents bare 10-digit IDs (NPIs, account numbers) from matching as
# phone numbers. Tradeoff: bare "5551234567" without any separator will be
# missed, but those are rare in real API responses and the false-positive
# reduction is worth it.
_PHONE = re.compile(
    r"\b(?:\+?1[-.\s]?)?(?:\(\d{3}\)\s?|\d{3}[-.\s])\d{3}[-.\s]\d{4}\b"
)
_AADHAAR = re.compile(r"\b\d{4}[\s-]\d{4}[\s-]\d{4}\b")
_CC_VISA = re.compile(r"\b4\d{3}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b")
_CC_MC = re.compile(r"\b5[1-5]\d{2}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b")
_CC_AMEX = re.compile(r"\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b")
_CC_DISCOVER = re.compile(r"\b6(?:011|5\d{2})[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b")

_DOB = re.compile(
    r"(?:dob|date of birth|birth ?date)[\"'\s:=]*"
    r"([0-9]{1,4}[-/][0-9]{1,2}[-/][0-9]{1,4})",
    re.IGNORECASE,
)
_MRN = re.compile(
    r"(?:mrn|medical record (?:no|number|#))[\"'\s:=#]*"
    r"([A-Z0-9][A-Z0-9-]{3,})",
    re.IGNORECASE,
)
_INSURANCE = re.compile(
    r"(?:insurance|policy|member)[ _-]?id[\"'\s:=#]*"
    r"([A-Z0-9][A-Z0-9-]{3,})",
    re.IGNORECASE,
)

# Context-required patterns: matched only when a disambiguating keyword
# appears within CONTEXT_WINDOW chars on either side.
_TEN_DIGITS = re.compile(r"\b\d{10}\b")
_ICD10 = re.compile(r"\b([A-TV-Z][0-9][0-9A-Z](?:\.[0-9A-Z]{1,4})?)\b")


def _redact(value: str) -> str:
    """Mask a PHI value: keep first 2 + last 2 chars, asterisks in between.

    Values of 4 chars or fewer are fully masked to avoid revealing them.
    """
    if len(value) <= 4:
        return "*" * len(value)
    return value[:2] + "*" * (len(value) - 4) + value[-2:]


def _has_context(text: str, match: re.Match[str], keywords: tuple[str, ...]) -> bool:
    start, end = match.span()
    window = text[max(0, start - CONTEXT_WINDOW):end + CONTEXT_WINDOW].lower()
    return any(kw in window for kw in keywords)


def _find_phi(text: str) -> list[_Hit]:
    """Scan ``text`` for PHI patterns, capped at MAX_HITS_PER_RESPONSE."""
    hits: list[_Hit] = []
    limit_reached = False

    def add(phi_type: str, value: str) -> None:
        nonlocal limit_reached
        hits.append(_Hit(phi_type, value))
        if len(hits) >= MAX_HITS_PER_RESPONSE:
            limit_reached = True

    direct = (
        ("SSN", _SSN),
        ("email", _EMAIL),
        ("phone", _PHONE),
        ("Aadhaar", _AADHAAR),
        ("credit_card", _CC_VISA),
        ("credit_card", _CC_MC),
        ("credit_card", _CC_AMEX),
        ("credit_card", _CC_DISCOVER),
    )
    for phi_type, pat in direct:
        for m in pat.finditer(text):
            add(phi_type, m.group(0))
            if limit_reached:
                return hits

    grouped = (("DOB", _DOB), ("MRN", _MRN), ("insurance_id", _INSURANCE))
    for phi_type, pat in grouped:
        for m in pat.finditer(text):
            add(phi_type, m.group(1))
            if limit_reached:
                return hits

    for m in _TEN_DIGITS.finditer(text):
        if _has_context(text, m, ("npi", "provider")):
            add("NPI", m.group(0))
            if limit_reached:
                return hits

    for m in _ICD10.finditer(text):
        if _has_context(text, m, ("icd", "diagnosis", "code")):
            add("ICD-10", m.group(1))
            if limit_reached:
                return hits

    return hits


def _count_healthcare_keywords(text: str) -> int:
    lower = text.lower()
    return sum(1 for kw in HEALTHCARE_KEYWORDS if kw in lower)


def _format_evidence(hits: list[_Hit]) -> str:
    return "; ".join(f"{h.phi_type}={_redact(h.raw)}" for h in hits)


def _safe_get(client: SafeHttpClient, url: str) -> Response | None:
    try:
        return client.get(url, allow_redirects=False)
    except OutOfScopeError:
        return None
    except Exception:
        return None


def _check_public_endpoints(client: SafeHttpClient) -> Iterator[Finding]:
    compliance = mapping_for(Category.PHI_LEAKAGE)
    for path in PUBLIC_ENDPOINTS:
        url = urljoin(client.base_url, path)
        resp = _safe_get(client, url)
        if resp is None:
            continue
        body = resp.text or ""
        hits = _find_phi(body)
        if hits:
            yield Finding(
                title=f"PHI exposed on unauthenticated endpoint {path}",
                description=(
                    f"Found {len(hits)} PHI value(s) in the response body of "
                    f"{path}, accessible without authentication. Under HIPAA "
                    f"this constitutes unauthorized disclosure until "
                    f"affirmatively disproven."
                ),
                severity=Severity.CRITICAL,
                category=Category.PHI_LEAKAGE,
                location=url,
                evidence=_format_evidence(hits),
                remediation=(
                    "Require authentication on this endpoint and strip PHI "
                    "from any response that an unauthenticated caller could "
                    "trigger. Treat as a HIPAA breach until proven otherwise "
                    "(45 CFR 164.402)."
                ),
                compliance=compliance,
                cwe="CWE-359",
                owasp=OWASP_REF,
            )
            continue
        kw_count = _count_healthcare_keywords(body)
        if kw_count >= 2:
            yield Finding(
                title=f"Clinical-content keywords on unauthenticated endpoint {path}",
                description=(
                    f"Found {kw_count} healthcare keywords in the response "
                    f"body of {path}. No PHI matched explicit patterns, but "
                    f"the content reads as clinical and warrants review."
                ),
                severity=Severity.MEDIUM,
                category=Category.PHI_LEAKAGE,
                location=url,
                evidence=f"healthcare_keyword_count={kw_count}",
                remediation=(
                    "Review the endpoint's purpose. If it surfaces clinical "
                    "data, place it behind authentication; if not, rename "
                    "fields to reduce false-positive risk."
                ),
                compliance=compliance,
                cwe="CWE-359",
                owasp=OWASP_REF,
            )


def _check_error_responses(client: SafeHttpClient) -> Iterator[Finding]:
    compliance = mapping_for(Category.PHI_LEAKAGE)
    for path in ERROR_PROBES:
        url = urljoin(client.base_url, path)
        resp = _safe_get(client, url)
        if resp is None:
            continue
        body = resp.text or ""
        hits = _find_phi(body)
        if not hits:
            continue
        yield Finding(
            title=f"PHI echoed in error response from {path}",
            description=(
                f"The application returned {len(hits)} PHI value(s) in the "
                f"body of a {resp.status_code} response. Verbose error "
                f"envelopes that echo PHI leak data even to callers who "
                f"never saw a successful response."
            ),
            severity=Severity.HIGH,
            category=Category.PHI_LEAKAGE,
            location=url,
            evidence=_format_evidence(hits),
            remediation=(
                "Sanitize error responses. Return a generic error envelope "
                "and log detail server-side. Never echo user input, query "
                "parameters, or database rows in error bodies."
            ),
            compliance=compliance,
            cwe="CWE-209",
            owasp=OWASP_REF,
        )


def _check_response_headers(client: SafeHttpClient) -> Iterator[Finding]:
    compliance = mapping_for(Category.PHI_LEAKAGE)
    url = urljoin(client.base_url, "/")
    resp = _safe_get(client, url)
    if resp is None:
        return

    suspicious: list[tuple[str, str]] = []
    phi_in_headers: list[_Hit] = []
    for name, value in resp.headers.items():
        if name.lower() in SUSPICIOUS_HEADERS:
            suspicious.append((name, value))
        if len(phi_in_headers) < MAX_HITS_PER_RESPONSE:
            for hit in _find_phi(value):
                phi_in_headers.append(hit)
                if len(phi_in_headers) >= MAX_HITS_PER_RESPONSE:
                    break

    if suspicious:
        evidence = "; ".join(f"{n}={_redact(v)}" for n, v in suspicious)
        yield Finding(
            title="Suspicious PHI-bearing response header(s) detected",
            description=(
                f"Response advertises {len(suspicious)} header(s) whose "
                f"names suggest PHI is being returned out-of-band. Headers "
                f"are logged by proxies, CDNs, and browser dev tools — any "
                f"PHI carried there is more leaky than equivalent body data."
            ),
            severity=Severity.HIGH,
            category=Category.PHI_LEAKAGE,
            location=url,
            evidence=evidence,
            remediation=(
                "Remove headers that carry user-identifying data. Move "
                "anything that must travel with the response into the body "
                "behind authentication, and audit upstream middleware that "
                "may be setting these headers."
            ),
            compliance=compliance,
            cwe="CWE-200",
            owasp=OWASP_REF,
        )

    if phi_in_headers:
        yield Finding(
            title="PHI value(s) in response headers",
            description=(
                f"Detected {len(phi_in_headers)} PHI pattern match(es) in "
                f"response header values. Even single-request exposure to "
                f"intermediaries qualifies as transmission of PHI."
            ),
            severity=Severity.HIGH,
            category=Category.PHI_LEAKAGE,
            location=url,
            evidence=_format_evidence(phi_in_headers),
            remediation=(
                "Audit which middleware sets these headers and strip the "
                "PHI before the response is finalized."
            ),
            compliance=compliance,
            cwe="CWE-200",
            owasp=OWASP_REF,
        )


def scan(client: SafeHttpClient) -> Iterator[Finding]:
    """Run all PHI-leakage checks against ``client``'s base URL.

    Yields :class:`Finding` objects in execution order: unauthenticated
    endpoint probes first, then error-response probes, then response-header
    inspection.
    """
    yield from _check_public_endpoints(client)
    yield from _check_error_responses(client)
    yield from _check_response_headers(client)
