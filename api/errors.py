"""Domain exception types used by the route layer.

These map cleanly to HTTP statuses in :mod:`api.main` so route handlers
can stay free of HTTP-specific concerns.
"""

from __future__ import annotations


class NotFoundError(Exception):
    """Raised when a resource doesn't exist in the current tenant context."""

    def __init__(self, message: str = "not_found") -> None:
        """Store the public-facing detail string."""
        super().__init__(message)
        self.message = message


class AuthorizationError(Exception):
    """Raised when the caller is authenticated but not permitted."""

    def __init__(self, message: str = "forbidden") -> None:
        """Store the public-facing detail string."""
        super().__init__(message)
        self.message = message
