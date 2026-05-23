"""``users`` table.

The User model uses ``fastapi_users.db.SQLAlchemyBaseUserTableUUID`` as
a base in place of our own :class:`UUIDMixin`. That base contributes
``id``, ``email``, ``hashed_password``, ``is_active``, ``is_superuser``,
and ``is_verified`` — exactly the columns FastAPI-Users expects to find
when it manages auth. Mixing FastAPI-Users' base with ``UUIDMixin``
would double-declare ``id``; per CLAUDE.md guidance, we prefer the
FastAPI-Users column definition. Other models continue to use
:class:`UUIDMixin`.

We override ``id`` here to keep our ``gen_random_uuid()`` server-side
default — FastAPI-Users itself only provides a Python-side ``uuid.uuid4``
default, but we want inserts that bypass the ORM (e.g. raw SQL,
``INSERT ... DEFAULT VALUES``) to still get a generated UUID.

NOTE: a user belongs to exactly one organization in v1. Multi-org
membership is a v2 concern (will require a join table).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from fastapi_users.db import SQLAlchemyBaseUserTableUUID
from sqlalchemy import DateTime, ForeignKey, Index, String, text
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from api.models.base import Base, TimestampMixin

if TYPE_CHECKING:  # pragma: no cover
    from api.models.organization import Organization


class User(SQLAlchemyBaseUserTableUUID, Base, TimestampMixin):
    """A human account scoped to a single organization (v1)."""

    __tablename__ = "users"
    __table_args__ = (
        Index("ix_users_organization_id", "organization_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    role: Mapped[str] = mapped_column(
        String(32), nullable=False, default="member", server_default="member"
    )
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    organization: Mapped["Organization"] = relationship(back_populates="users")
