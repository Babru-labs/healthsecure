"""Pydantic schemas exposed by FastAPI-Users.

These shape the request/response payloads for the ``/users`` and
``/auth`` routes that FastAPI-Users mounts. Custom fields beyond the
defaults (``organization_id``, ``role``) live here so they round-trip
through the auth surface.
"""

from __future__ import annotations

import uuid

from fastapi_users import schemas
from pydantic import Field


class UserRead(schemas.BaseUser[uuid.UUID]):
    """Public user representation: never exposes ``hashed_password``."""

    organization_id: uuid.UUID
    role: str


class UserCreate(schemas.BaseUserCreate):
    """Body accepted by FastAPI-Users' /register route.

    NOTE: the project's primary signup path is ``POST /signup`` (which
    also creates an organization). This schema is kept available for
    invitation-based user creation in a later prompt.
    """

    organization_id: uuid.UUID
    role: str = Field(default="member", max_length=32)


class UserUpdate(schemas.BaseUserUpdate):
    """Body accepted by FastAPI-Users' /users/me PATCH route."""

    role: str | None = Field(default=None, max_length=32)
