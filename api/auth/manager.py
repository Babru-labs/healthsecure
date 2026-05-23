"""UserManager — FastAPI-Users hook implementation.

Overrides three hooks:

* :meth:`UserManager.on_after_register` — log the registration.
* :meth:`UserManager.on_after_login`    — stamp ``last_login_at``.
* :meth:`UserManager.validate_password` — enforce min length + content.

Validation policy is deliberately simple: 12 chars, at least one letter
and one digit, must not contain the email's local-part. NIST-grade
rules (breach-list checks etc.) are a later concern.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import AsyncGenerator
from datetime import datetime, timezone
from typing import Optional

from fastapi import Depends, Request, Response
from fastapi_users import BaseUserManager, InvalidPasswordException, UUIDIDMixin
from fastapi_users.db import SQLAlchemyUserDatabase
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.schemas import UserCreate
from api.config import get_settings
from api.db import get_db
from api.models.user import User
from scanner.utils.logging import get_logger

log = get_logger("api.auth")


async def get_user_db(
    session: AsyncSession = Depends(get_db),
) -> AsyncGenerator[SQLAlchemyUserDatabase, None]:
    """FastAPI dependency: yield the SQLAlchemy user-DB adapter."""
    yield SQLAlchemyUserDatabase(session, User)


class UserManager(UUIDIDMixin, BaseUserManager[User, uuid.UUID]):
    """Project-specific user manager.

    ``reset_password_token_secret`` / ``verification_token_secret`` are
    reused from the JWT secret — these tokens are unrelated to login
    auth but are signed similarly. If/when we add an email-verification
    flow we can rotate them independently.
    """

    @property
    def reset_password_token_secret(self) -> str:
        """Secret used when signing password-reset tokens."""
        return get_settings().jwt_secret

    @property
    def verification_token_secret(self) -> str:
        """Secret used when signing email-verification tokens."""
        return get_settings().jwt_secret

    async def on_after_register(
        self, user: User, request: Optional[Request] = None
    ) -> None:
        """Log the new registration. No side effects beyond logging."""
        log.info("user.registered id=%s email=%s org=%s", user.id, user.email, user.organization_id)

    async def on_after_login(
        self,
        user: User,
        request: Optional[Request] = None,
        response: Optional[Response] = None,
    ) -> None:
        """Stamp ``last_login_at`` on the user."""
        await self.user_db.update(user, {"last_login_at": datetime.now(timezone.utc)})

    async def validate_password(
        self,
        password: str,
        user: "UserCreate | User",
    ) -> None:
        """Reject passwords that fail HealthSecure's minimum rules.

        Rules:
          * at least 12 characters,
          * at least one letter and one digit,
          * must not contain the email's local-part (case-insensitive).
        """
        if len(password) < 12:
            raise InvalidPasswordException(reason="Password must be at least 12 characters.")
        if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
            raise InvalidPasswordException(
                reason="Password must contain at least one letter and one digit."
            )
        email = getattr(user, "email", None)
        if email:
            local = email.split("@", 1)[0].lower()
            # Only enforce for substantive local-parts: rejecting any
            # password that contains the letter "a" because the email is
            # "a@example.com" would be absurd.
            if len(local) >= 4 and local in password.lower():
                raise InvalidPasswordException(
                    reason="Password must not contain the email's local-part."
                )


async def get_user_manager(
    user_db: SQLAlchemyUserDatabase = Depends(get_user_db),
) -> AsyncGenerator[UserManager, None]:
    """FastAPI dependency: yield a configured :class:`UserManager`."""
    yield UserManager(user_db)
