"""Symmetric encryption for secrets stored at rest.

Auth tokens, webhook signing secrets, and similar material are encrypted
with a Fernet key derived from ``settings.encryption_key``. The key MUST
be a 32-byte url-safe base64 string (i.e. a valid Fernet key). Anything
else raises ``InvalidEncryptionKey`` at import-time of the consuming
module, so misconfiguration is caught at startup rather than at first use.
"""

from __future__ import annotations

import binascii
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken

from api.config import get_settings


class InvalidEncryptionKey(ValueError):
    """Raised when ``settings.encryption_key`` is not a valid Fernet key."""


class DecryptionError(ValueError):
    """Raised when ciphertext cannot be decrypted with the configured key."""


@lru_cache(maxsize=1)
def _fernet() -> Fernet:
    """Return a cached ``Fernet`` instance keyed from settings."""
    raw_key = get_settings().encryption_key.encode("utf-8")
    try:
        return Fernet(raw_key)
    except (binascii.Error, ValueError) as exc:
        raise InvalidEncryptionKey(
            "ENCRYPTION_KEY must be a 32-byte url-safe base64 string. "
            "Generate one with `python scripts/generate_keys.py`."
        ) from exc


def encrypt(plaintext: str) -> bytes:
    """Encrypt ``plaintext`` with the configured Fernet key.

    Returns the ciphertext as bytes, suitable for storage in a ``BYTEA``
    column.
    """
    if not isinstance(plaintext, str):
        raise TypeError("encrypt() expects a str")
    return _fernet().encrypt(plaintext.encode("utf-8"))


def decrypt(ciphertext: bytes) -> str:
    """Decrypt ``ciphertext`` produced by :func:`encrypt`.

    Raises ``DecryptionError`` if the token is malformed or was encrypted
    with a different key.
    """
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise TypeError("decrypt() expects bytes")
    try:
        return _fernet().decrypt(bytes(ciphertext)).decode("utf-8")
    except InvalidToken as exc:
        raise DecryptionError("Ciphertext could not be decrypted with the configured key.") from exc
