"""JWT bearer authentication backend.

Bearer transport (not cookie) so that the dashboard can store the token
in memory / sessionStorage without dealing with CSRF. Lifetime, secret,
and algorithm all come from :class:`api.config.Settings`.
"""

from __future__ import annotations

from fastapi_users.authentication import (
    AuthenticationBackend,
    BearerTransport,
    JWTStrategy,
)

from api.config import get_settings

bearer_transport = BearerTransport(tokenUrl="auth/jwt/login")


def get_jwt_strategy() -> JWTStrategy:
    """Build the JWT strategy from current settings.

    Called per-request so a settings rotation doesn't require a process
    restart (the ``lru_cache`` on :func:`get_settings` still applies).
    """
    settings = get_settings()
    return JWTStrategy(
        secret=settings.jwt_secret,
        lifetime_seconds=settings.jwt_expire_minutes * 60,
        algorithm=settings.jwt_algorithm,
    )


auth_backend = AuthenticationBackend(
    name="jwt",
    transport=bearer_transport,
    get_strategy=get_jwt_strategy,
)
