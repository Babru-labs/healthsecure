"""Schemas for the ``/organizations`` and ``/me`` routes."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from api.auth.schemas import UserRead


class OrganizationRead(BaseModel):
    """Public organization representation."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    slug: str
    plan: str
    is_active: bool
    created_at: datetime
    updated_at: datetime


class OrganizationUpdate(BaseModel):
    """Body accepted by PATCH /organizations/current — owner-only fields."""

    name: str | None = Field(default=None, max_length=255)


class MeResponse(BaseModel):
    """Response shape for GET /me — current user + their org."""

    user: UserRead
    organization: OrganizationRead
