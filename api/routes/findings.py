"""``/findings`` routes — list / get / status update."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.deps import current_active_user
from api.db import get_db
from api.models.finding import Finding
from api.models.user import User
from api.repositories.findings import FindingRepository
from api.routes.deps import get_finding_repo, require_writer
from api.schemas.findings import FindingRead, FindingStatusUpdate

router = APIRouter(tags=["findings"])


@router.get("/findings", response_model=list[FindingRead])
async def list_findings(
    session: Annotated[AsyncSession, Depends(get_db)],
    user: Annotated[User, Depends(current_active_user)],
    severity: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    target_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[FindingRead]:
    """List findings across the caller's org, filterable."""
    stmt = (
        select(Finding)
        .where(Finding.organization_id == user.organization_id)
        .order_by(Finding.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity)
    if status_filter is not None:
        stmt = stmt.where(Finding.status == status_filter)
    if target_id is not None:
        # Findings don't store target_id directly; join through scans.
        from api.models.scan import Scan

        stmt = stmt.join(Scan, Scan.id == Finding.scan_id).where(Scan.target_id == target_id)

    result = await session.execute(stmt)
    return [FindingRead.model_validate(f) for f in result.scalars().all()]


@router.get("/findings/{finding_id}", response_model=FindingRead)
async def get_finding(
    finding_id: uuid.UUID,
    _: Annotated[User, Depends(current_active_user)],
    repo: Annotated[FindingRepository, Depends(get_finding_repo)],
) -> FindingRead:
    """Return one finding, scoped to the caller's org."""
    finding = await repo.get(finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="finding_not_found")
    return FindingRead.model_validate(finding)


@router.patch("/findings/{finding_id}/status", response_model=FindingRead)
async def update_finding_status(
    finding_id: uuid.UUID,
    body: FindingStatusUpdate,
    session: Annotated[AsyncSession, Depends(get_db)],
    user: Annotated[User, Depends(require_writer)],
    repo: Annotated[FindingRepository, Depends(get_finding_repo)],
) -> FindingRead:
    """Change a finding's status; stamps acknowledged_at/by when leaving 'open'."""
    finding = await repo.get(finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="finding_not_found")
    finding.status = body.status
    if body.status in ("acknowledged", "false_positive", "fixed"):
        finding.acknowledged_at = datetime.now(timezone.utc)
        finding.acknowledged_by_user_id = user.id
    await session.commit()
    await session.refresh(finding)
    return FindingRead.model_validate(finding)
