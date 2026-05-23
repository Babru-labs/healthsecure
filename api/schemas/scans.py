"""Schemas for the ``/scans`` routes."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class ScanCreate(BaseModel):
    """Body for POST /scans — minimal: just identify the target."""

    target_id: uuid.UUID


class ScanRead(BaseModel):
    """Response shape for a scan row."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    target_id: uuid.UUID
    status: str
    triggered_by: str
    triggered_by_user_id: uuid.UUID | None
    started_at: datetime | None
    completed_at: datetime | None
    modules_run: list[str]
    errors: list[str]
    summary: dict[str, Any]
    worker_id: str | None
    scanner_version: str | None
    created_at: datetime
    updated_at: datetime
