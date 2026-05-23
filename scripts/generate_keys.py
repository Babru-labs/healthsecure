#!/usr/bin/env python3
"""Print fresh ENCRYPTION_KEY and JWT_SECRET values for the ``.env`` file.

Usage::

    python scripts/generate_keys.py

The script prints two lines that can be pasted directly into ``.env``.
Each invocation produces fresh, independent values.
"""

from __future__ import annotations

import secrets

from cryptography.fernet import Fernet


def main() -> None:
    """Emit ENCRYPTION_KEY and JWT_SECRET lines on stdout."""
    encryption_key = Fernet.generate_key().decode("utf-8")
    jwt_secret = secrets.token_urlsafe(64)
    print(f"ENCRYPTION_KEY={encryption_key}")
    print(f"JWT_SECRET={jwt_secret}")


if __name__ == "__main__":
    main()
