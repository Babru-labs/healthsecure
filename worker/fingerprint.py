"""Stable fingerprint for ``Finding`` rows.

Used now as a per-finding identity column; later it will drive cross-scan
deduplication (collapsing the same finding into one issue across many
historical scans). The function is intentionally pure — no DB lookup,
no clock, no environment — so it stays stable across worker restarts.
"""

from __future__ import annotations

import hashlib


def finding_fingerprint(module: str, title: str, location: str) -> str:
    """Return a stable SHA-256 hex digest for ``(module, title, location)``.

    Inputs are lowercased and whitespace-stripped before hashing so cosmetic
    differences (case, trailing space) don't produce different fingerprints.
    The hex digest is 64 chars — matches the ``findings.fingerprint`` column.
    """
    parts = "|".join(
        [
            (module or "").strip().lower(),
            (title or "").strip().lower(),
            (location or "").strip().lower(),
        ]
    )
    return hashlib.sha256(parts.encode("utf-8")).hexdigest()
