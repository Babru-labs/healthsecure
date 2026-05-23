"""TLS configuration checks: scheme, certificate validity, expiration,
weak protocol acceptance.

This is the one module that bypasses SafeHttpClient — TLS handshakes
need raw socket access for cert and protocol inspection. We still
respect the target by deriving host/port from ``client.base_url`` and
never making non-TLS network calls. The top-level ``scan`` catches all
exceptions so DNS failures, unreachable hosts, etc. don't break the
orchestrator.
"""

from __future__ import annotations

import socket
import ssl
from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from ..compliance import mapping_for
from ..models import Category, Finding, Severity
from ..utils.http_client import SafeHttpClient


CERT_TIMEOUT = 10.0
PROBE_TIMEOUT = 5.0
EXPIRY_WARNING_DAYS = 30
CERT_DATE_FORMAT = "%b %d %H:%M:%S %Y %Z"
OWASP_TLS_REF = "A02:2021"


def _http_finding(base_url: str, scheme: str) -> Finding:
    return Finding(
        title="Target not served over HTTPS",
        description=(
            "Base URL uses an unencrypted scheme; all PHI in transit is "
            "exposed to any network observer between client and server. "
            "HIPAA Transmission Security explicitly requires encryption."
        ),
        severity=Severity.CRITICAL,
        category=Category.TLS,
        location=base_url,
        evidence=f"scheme={scheme!r}",
        remediation=(
            "Terminate TLS at the load balancer or application layer; "
            "redirect plain HTTP to HTTPS; set HSTS to prevent downgrade."
        ),
        compliance=mapping_for(Category.TLS),
        cwe="CWE-319",
        owasp=OWASP_TLS_REF,
    )


def _cert_verify_finding(location: str, message: str) -> Finding:
    return Finding(
        title="TLS certificate failed validation",
        description=(
            "The server's certificate could not be validated by Python's "
            "default trust store. Either the chain is incomplete, the "
            "hostname does not match, or a self-signed cert is in use in "
            "production."
        ),
        severity=Severity.CRITICAL,
        category=Category.TLS,
        location=location,
        evidence=message,
        remediation=(
            "Issue a certificate from a publicly trusted CA matching the "
            "hostname clients use; serve the complete chain."
        ),
        compliance=mapping_for(Category.TLS),
        cwe="CWE-295",
        owasp=OWASP_TLS_REF,
    )


def _check_cert_expiration(not_after: str, location: str) -> Finding | None:
    """Return a Finding for an expired or soon-expiring cert, else None.

    ``not_after`` must be in ``CERT_DATE_FORMAT``. Returns None on any
    parsing failure rather than crashing the scan.
    """
    try:
        expiry = datetime.strptime(not_after, CERT_DATE_FORMAT).replace(
            tzinfo=timezone.utc
        )
    except (ValueError, TypeError):
        return None
    now = datetime.now(timezone.utc)
    delta = expiry - now
    days = delta.days

    if delta.total_seconds() < 0:
        return Finding(
            title="TLS certificate is expired",
            description=(
                f"Certificate expired {abs(days)} day(s) ago. Most "
                f"browsers refuse the connection outright; the few that "
                f"warn place PHI at risk on legacy clients."
            ),
            severity=Severity.CRITICAL,
            category=Category.TLS,
            location=location,
            evidence=f"notAfter={not_after}",
            remediation=(
                "Renew immediately and automate renewal via Let's Encrypt "
                "+ cert-manager (Kubernetes) or certbot (VMs)."
            ),
            compliance=mapping_for(Category.TLS),
            cwe="CWE-298",
            owasp=OWASP_TLS_REF,
        )

    if days < EXPIRY_WARNING_DAYS:
        return Finding(
            title="TLS certificate expires soon",
            description=(
                f"Certificate expires in {days} day(s). Outages caused by "
                f"lapsed certs are a leading source of unplanned "
                f"healthcare-system downtime."
            ),
            severity=Severity.MEDIUM,
            category=Category.TLS,
            location=location,
            evidence=f"notAfter={not_after}",
            remediation=(
                "Set up automated renewal (cert-manager, certbot, or any "
                "ACME client) with monitoring on the renewal job itself."
            ),
            compliance=mapping_for(Category.TLS),
            cwe="CWE-298",
            owasp=OWASP_TLS_REF,
        )

    return None


def _old_versions() -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    for label, attr in (("TLSv1.0", "TLSv1"), ("TLSv1.1", "TLSv1_1")):
        version = getattr(ssl.TLSVersion, attr, None)
        if version is not None:
            out.append((label, version))
    return out


_OLD_VERSIONS = _old_versions()


def _probe_old_tls(
    host: str,
    port: int,
    location: str,
    label: str,
    version: Any,
) -> Iterator[Finding]:
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ValueError, AttributeError):
        return

    try:
        with socket.create_connection((host, port), timeout=PROBE_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                yield Finding(
                    title=f"Server accepts deprecated {label}",
                    description=(
                        f"The server completed a {label} handshake. "
                        f"TLS 1.0 and 1.1 are deprecated by all major "
                        f"browsers and carry known vulnerabilities "
                        f"(BEAST, POODLE). PHI carried over these "
                        f"protocols is at risk."
                    ),
                    severity=Severity.HIGH,
                    category=Category.TLS,
                    location=location,
                    evidence=f"negotiated_protocol={label}",
                    remediation=(
                        "Disable TLS 1.0 and 1.1 on the listening load "
                        "balancer / web server. Minimum TLS 1.2; prefer "
                        "TLS 1.3."
                    ),
                    compliance=mapping_for(Category.TLS),
                    cwe="CWE-326",
                    owasp=OWASP_TLS_REF,
                )
    except (ssl.SSLError, OSError, socket.timeout):
        # Handshake refused — server rejects the old protocol. Good.
        return


def _run(client: SafeHttpClient) -> Iterator[Finding]:
    parsed = urlparse(client.base_url)
    if parsed.scheme.lower() != "https":
        yield _http_finding(client.base_url, parsed.scheme)
        return

    host = parsed.hostname
    if not host:
        return
    port = parsed.port or 443
    location = f"{host}:{port}"

    cert: dict[str, Any] | None = None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=CERT_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        yield _cert_verify_finding(location, str(exc))
        return
    except (OSError, socket.timeout):
        return

    if cert:
        not_after = cert.get("notAfter")
        if isinstance(not_after, str):
            finding = _check_cert_expiration(not_after, location)
            if finding is not None:
                yield finding

    for label, version in _OLD_VERSIONS:
        yield from _probe_old_tls(host, port, location, label, version)


def scan(client: SafeHttpClient) -> Iterator[Finding]:
    """Run TLS checks against ``client``'s base URL host."""
    try:
        yield from _run(client)
    except Exception:
        return
