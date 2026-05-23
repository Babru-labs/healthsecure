"""IDOR (Insecure Direct Object Reference) detection for healthcare APIs.

Why this is THE healthcare API vulnerability: a logged-in patient hits
``/api/v1/patients/123`` (their own record), then tries ``124`` and gets
someone else's chart. Generic DAST tools miss it because they don't know
that ``patients``, ``encounters``, and ``prescriptions`` are sensitive
collections. This module knows.

Safety contract: GET only. Never DELETE/PUT/PATCH/POST against ``/{id}`` —
those could mutate live records. All traffic flows through SafeHttpClient
so rate limits and scope checks apply.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from urllib.parse import urljoin

from requests import Response

from ..compliance import mapping_for
from ..models import Category, Finding, Severity
from ..utils.http_client import OutOfScopeError, SafeHttpClient


HEALTHCARE_RESOURCES: tuple[str, ...] = (
    "patients", "patient", "users", "user", "appointments", "appointment",
    "prescriptions", "prescription", "records", "medical-records",
    "visits", "encounters", "labs", "lab-results", "diagnoses",
    "documents", "files", "messages", "consultations",
)

URL_TEMPLATES: tuple[str, ...] = (
    "/api/v1/{resource}/{id}",
    "/api/{resource}/{id}",
)

DEFAULT_SEED_IDS: tuple[str, ...] = ("1", "2", "100", "1000")

MIN_BODY_BYTES = 50
MIN_KEYS = 3
KEY_OVERLAP_MIN_COUNT = 3
KEY_OVERLAP_MIN_RATIO = 0.6
LENGTH_DIFF_MAX_RATIO = 0.5
OWASP_REF = "A01:2021"

_HEX_RE = re.compile(r"[a-f0-9]+")
_JSON_KEY_RE = re.compile(r'"([a-zA-Z_][a-zA-Z0-9_]*)"\s*:')


def _safe_get(client: SafeHttpClient, url: str) -> Response | None:
    try:
        return client.get(url, allow_redirects=False)
    except OutOfScopeError:
        return None
    except Exception:
        return None


def _compute_neighbor(seed: str) -> str | None:
    """Return a "near" ID likely to expose IDOR, or None if seed is unsuitable.

    Numeric seeds increment by one (decrement if at int63 ceiling). Hex
    seeds flip the last character: ``0`` → ``1``; anything else → ``0``.
    Non-numeric, non-hex seeds are skipped — guessing a plausible neighbor
    for arbitrary strings produces too many false negatives to be useful.
    """
    if not seed:
        return None
    if seed.isdigit():
        n = int(seed)
        if n >= (1 << 63) - 1:
            return str(n - 1)
        return str(n + 1)
    if _HEX_RE.fullmatch(seed.lower()):
        last = seed[-1].lower()
        flipped = "1" if last == "0" else "0"
        return seed[:-1] + flipped
    return None


def _extract_keys(body: str) -> set[str]:
    return set(_JSON_KEY_RE.findall(body))


def _looks_like_same_shape(body_a: str, body_b: str) -> bool:
    """Heuristic: do two response bodies look like the same resource type?

    Length-bounded JSON-key overlap. Tolerates malformed/partial JSON since
    we never actually parse — a stricter parser would miss IDOR on APIs
    that return slightly-broken responses (common in early-stage systems).
    """
    if not body_a or not body_b:
        return False
    la, lb = len(body_a), len(body_b)
    larger = max(la, lb)
    if abs(la - lb) > LENGTH_DIFF_MAX_RATIO * larger:
        return False
    keys_a = _extract_keys(body_a)
    keys_b = _extract_keys(body_b)
    if len(keys_a) < MIN_KEYS or len(keys_b) < MIN_KEYS:
        return False
    overlap = keys_a & keys_b
    if len(overlap) < KEY_OVERLAP_MIN_COUNT:
        return False
    smaller = min(len(keys_a), len(keys_b))
    if smaller == 0 or len(overlap) / smaller < KEY_OVERLAP_MIN_RATIO:
        return False
    return True


def _build_finding(
    resource: str,
    base_url: str,
    base_path: str,
    base_body: str,
    neighbor_url: str,
    neighbor_path: str,
    neighbor_body: str,
) -> Finding:
    compliance = mapping_for(Category.IDOR)
    evidence = (
        f"GET {base_path} -> 200 ({len(base_body)} bytes); "
        f"GET {neighbor_path} -> 200 ({len(neighbor_body)} bytes); "
        f"response shapes matched (key overlap + bounded length diff)"
    )
    remediation = (
        "Enforce object-level authorization server-side: every request "
        "must verify that the authenticated principal owns or is "
        "permitted to access the requested object. Unguessable IDs (UUIDs, "
        "ULIDs) are NOT a substitute for authorization checks — they only "
        "raise the cost of discovery. Where possible, prefer scoped "
        "resource patterns like /api/v1/me/appointments that derive the "
        "owner from the session and eliminate the parameterized ID."
    )
    description = (
        f"Two consecutive {resource} object IDs returned similarly-shaped "
        f"200 responses, indicating the server does not check whether the "
        f"caller is permitted to access the requested record. Any "
        f"authenticated user can iterate IDs to harvest other users' data."
    )
    return Finding(
        title=f"IDOR: object-level authorization missing on {resource} endpoint",
        description=description,
        severity=Severity.CRITICAL,
        category=Category.IDOR,
        location=f"{base_url} -> {neighbor_url}",
        evidence=evidence,
        remediation=remediation,
        compliance=compliance,
        cwe="CWE-639",
        owasp=OWASP_REF,
    )


def scan(
    client: SafeHttpClient,
    test_user_ids: list[str] | None = None,
) -> Iterator[Finding]:
    """Probe healthcare resource endpoints for IDOR.

    ``test_user_ids`` should be IDs the operator already knows exist in
    the target system (typically from ``ScanTarget.test_user_ids``). If
    None, falls back to numeric defaults — useful only against very weak
    systems but a reasonable baseline.
    """
    seeds = list(test_user_ids) if test_user_ids else list(DEFAULT_SEED_IDS)

    for resource in HEALTHCARE_RESOURCES:
        finding_yielded = False
        for template in URL_TEMPLATES:
            if finding_yielded:
                break
            template_saw_200 = False
            for seed in seeds:
                base_path = template.format(resource=resource, id=seed)
                base_url = urljoin(client.base_url, base_path)
                base_resp = _safe_get(client, base_url)
                if base_resp is None or base_resp.status_code != 200:
                    continue
                base_body = base_resp.text or ""
                if len(base_body) <= MIN_BODY_BYTES:
                    continue
                template_saw_200 = True

                neighbor = _compute_neighbor(seed)
                if neighbor is None:
                    continue
                neighbor_path = template.format(resource=resource, id=neighbor)
                neighbor_url = urljoin(client.base_url, neighbor_path)
                n_resp = _safe_get(client, neighbor_url)
                if n_resp is None or n_resp.status_code != 200:
                    continue
                n_body = n_resp.text or ""
                if not _looks_like_same_shape(base_body, n_body):
                    continue

                yield _build_finding(
                    resource=resource,
                    base_url=base_url,
                    base_path=base_path,
                    base_body=base_body,
                    neighbor_url=neighbor_url,
                    neighbor_path=neighbor_path,
                    neighbor_body=n_body,
                )
                finding_yielded = True
                break

            # If the v1 template returned 200 anywhere, don't probe the
            # fallback — per spec, the first working template wins.
            if template_saw_200:
                break
