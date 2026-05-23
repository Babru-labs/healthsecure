"""Authentication and authorization checks.

Two checks: (1) sensitive endpoints reachable without credentials, and
(2) login endpoints missing brute-force protection. The login probe has
a hardcoded ceiling of 5 attempts per path — we cannot ever look like a
brute-force attacker. ``LOGIN_PROBE_ATTEMPTS`` is not configurable on
purpose.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from urllib.parse import urljoin

from requests import Response

from ..compliance import mapping_for
from ..models import Category, Finding, Severity
from ..utils.http_client import OutOfScopeError, SafeHttpClient


UNAUTH_PROBE_PATHS: tuple[str, ...] = (
    "/api/v1/patients",
    "/api/v1/users",
    "/api/v1/appointments",
    "/api/v1/prescriptions",
    "/api/v1/records",
    "/api/v1/admin",
    "/admin",
    "/api/admin",
    "/api/v1/users/me",
    "/api/v1/profile",
)

LOGIN_PROBE_PATHS: tuple[str, ...] = (
    "/api/v1/auth/login",
    "/api/login",
    "/login",
    "/auth/login",
)

# Safety hardcap. Do not raise.
LOGIN_PROBE_ATTEMPTS = 5
RATE_LIMIT_ACCEPTABLE_STATUSES: frozenset[int] = frozenset({400, 401, 422})
MIN_INTERESTING_BODY = 50
OWASP_AUTH_REF = "A01:2021"
OWASP_RATELIMIT_REF = "A07:2021"


def _safe_get_unauth(client: SafeHttpClient, url: str) -> Response | None:
    try:
        return client.get(url, allow_redirects=False, authenticated=False)
    except OutOfScopeError:
        return None
    except Exception:
        return None


def _safe_post_unauth(
    client: SafeHttpClient,
    url: str,
    json_body: dict[str, Any],
) -> Response | None:
    try:
        return client.post(
            url,
            json=json_body,
            allow_redirects=False,
            authenticated=False,
        )
    except OutOfScopeError:
        return None
    except Exception:
        return None


def _check_unauthenticated_access(client: SafeHttpClient) -> Iterator[Finding]:
    compliance = mapping_for(Category.AUTH)
    for path in UNAUTH_PROBE_PATHS:
        url = urljoin(client.base_url, path)
        resp = _safe_get_unauth(client, url)
        if resp is None or resp.status_code != 200:
            continue
        body = resp.text or ""
        if len(body) <= MIN_INTERESTING_BODY:
            continue
        snippet = body[:200].replace("\n", " ").replace("\r", " ")
        yield Finding(
            title=f"Sensitive endpoint accessible without authentication: {path}",
            description=(
                f"Path {path} returned a substantial 200 response without "
                f"credentials. Healthcare resource endpoints must enforce "
                f"authentication server-side; relying on client-side "
                f"routing or 'hidden URL' obscurity is not a defense."
            ),
            severity=Severity.CRITICAL,
            category=Category.AUTH,
            location=url,
            evidence=(
                f"status=200 body_bytes={len(body)} "
                f"first_200_chars={snippet!r}"
            ),
            remediation=(
                "Enforce authentication at the middleware level with "
                "auth-by-default and explicit allowlisting for genuinely "
                "public routes. Decorator-based protection is error-prone "
                "— endpoints get added without the decorator and silently "
                "expose data."
            ),
            compliance=compliance,
            cwe="CWE-306",
            owasp=OWASP_AUTH_REF,
        )


def _check_login_rate_limiting(client: SafeHttpClient) -> Iterator[Finding]:
    compliance = mapping_for(Category.AUTH)
    for path in LOGIN_PROBE_PATHS:
        url = urljoin(client.base_url, path)
        statuses: list[int] = []
        for i in range(LOGIN_PROBE_ATTEMPTS):
            body = {
                "username": f"hs-scan-probe-{i}",
                "password": "wrong-password",
            }
            resp = _safe_post_unauth(client, url, body)
            if resp is None:
                break
            statuses.append(resp.status_code)
            if resp.status_code not in RATE_LIMIT_ACCEPTABLE_STATUSES:
                # 429, 403, or anything else means rate-limiting or
                # different behavior — stop probing this path.
                break

        if (
            len(statuses) == LOGIN_PROBE_ATTEMPTS
            and all(s in RATE_LIMIT_ACCEPTABLE_STATUSES for s in statuses)
        ):
            yield Finding(
                title=f"No rate limiting detected on {path}",
                description=(
                    f"{LOGIN_PROBE_ATTEMPTS} consecutive failed login "
                    f"attempts against {path} were each accepted (no 429, "
                    f"no lockout, no apparent slowdown). An attacker can "
                    f"brute-force credentials at full speed."
                ),
                severity=Severity.HIGH,
                category=Category.AUTH,
                location=url,
                evidence=f"observed_statuses={statuses}",
                remediation=(
                    "Enforce per-IP and per-username rate limits with "
                    "exponential backoff. Add CAPTCHA after repeated "
                    "failures. Lock accounts after a threshold and alert "
                    "on lockouts."
                ),
                compliance=compliance,
                cwe="CWE-307",
                owasp=OWASP_RATELIMIT_REF,
            )
            return  # one finding maximum across all login paths


def scan(client: SafeHttpClient) -> Iterator[Finding]:
    """Run both auth checks."""
    yield from _check_unauthenticated_access(client)
    yield from _check_login_rate_limiting(client)
