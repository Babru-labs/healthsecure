"""Schemas for the ``/targets`` routes.

The encrypted auth token is intentionally never exposed: requests
specify it as ``auth_token`` (plaintext, encrypted at rest), responses
only carry ``auth_token_set: bool``.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, HttpUrl


class TargetCreate(BaseModel):
    """Body for POST /targets."""

    name: str = Field(min_length=1, max_length=255)
    base_url: HttpUrl
    scope: list[str] = Field(default_factory=list)
    excluded_paths: list[str] = Field(default_factory=list)
    test_user_ids: list[str] = Field(default_factory=list)
    auth_header: str = Field(default="Authorization", max_length=255)
    auth_token: str | None = None
    rate_limit_rps: float = Field(default=5.0, gt=0)
    enabled_modules: list[str] = Field(default_factory=list)


class TargetUpdate(BaseModel):
    """Body for PATCH /targets/{id} — every field optional."""

    name: str | None = Field(default=None, min_length=1, max_length=255)
    base_url: HttpUrl | None = None
    scope: list[str] | None = None
    excluded_paths: list[str] | None = None
    test_user_ids: list[str] | None = None
    auth_header: str | None = Field(default=None, max_length=255)
    auth_token: str | None = None
    rate_limit_rps: float | None = Field(default=None, gt=0)
    enabled_modules: list[str] | None = None
    is_active: bool | None = None


class TargetRead(BaseModel):
    """Response shape — never includes the plaintext or encrypted token."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    base_url: str
    scope: list[str]
    excluded_paths: list[str]
    test_user_ids: list[str]
    auth_header: str
    auth_token_set: bool
    rate_limit_rps: float
    enabled_modules: list[str]
    is_active: bool
    created_at: datetime
    updated_at: datetime
