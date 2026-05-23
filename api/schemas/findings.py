"""Schemas for the ``/findings`` routes."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict


class FindingRead(BaseModel):
    """Response shape for a single finding."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    scan_id: uuid.UUID
    module: str
    category: str
    severity: str
    title: str
    description: str
    location: str
    evidence: str
    remediation: str
    compliance: dict[str, Any]
    cwe: str | None
    owasp: str | None
    references: list[str]
    fingerprint: str
    status: str
    acknowledged_at: datetime | None
    acknowledged_by_user_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class FindingStatusUpdate(BaseModel):
    """Body for PATCH /findings/{id}/status."""

    status: Literal["open", "acknowledged", "false_positive", "fixed"]
