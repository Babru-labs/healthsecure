"""``/scans`` routes — list, create (queue), detail, findings, cancel.

The actual scan execution happens in a worker (next prompt). This
prompt only creates the ``queued`` row and validates the target.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.deps import current_active_user
from api.db import get_db
from api.models.finding import Finding
from api.models.scan import Scan
from api.models.user import User
from api.repositories.findings import FindingRepository
from api.repositories.scans import ScanRepository
from api.repositories.targets import TargetRepository
from api.routes.deps import (
    get_finding_repo,
    get_scan_repo,
    get_target_repo,
    require_writer,
)
from api.schemas.findings import FindingRead
from api.schemas.scans import ScanCreate, ScanRead

router = APIRouter(tags=["scans"])


@router.get("/scans", response_model=list[ScanRead])
async def list_scans(
    session: Annotated[AsyncSession, Depends(get_db)],
    user: Annotated[User, Depends(current_active_user)],
    target_id: uuid.UUID | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> list[ScanRead]:
    """List scans in the caller's org, optionally filtered."""
    stmt = (
        select(Scan)
        .where(Scan.organization_id == user.organization_id)
        .order_by(Scan.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    if target_id is not None:
        stmt = stmt.where(Scan.target_id == target_id)
    if status_filter is not None:
        stmt = stmt.where(Scan.status == status_filter)
    result = await session.execute(stmt)
    return [ScanRead.model_validate(s) for s in result.scalars().all()]


@router.post(
    "/scans",
    response_model=ScanRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_scan(
    body: ScanCreate,
    session: Annotated[AsyncSession, Depends(get_db)],
    user: Annotated[User, Depends(require_writer)],
    target_repo: Annotated[TargetRepository, Depends(get_target_repo)],
    scan_repo: Annotated[ScanRepository, Depends(get_scan_repo)],
) -> ScanRead:
    """Create a queued scan against ``target_id``.

    Worker pickup is the next prompt; here we only persist the row.
    A 404 is returned if the target doesn't belong to this org —
    deliberately the same response as a non-existent id, so callers
    can't probe for sibling tenants.
    """
    target = await target_repo.get(body.target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="target_not_found")

    scan = await scan_repo.create(
        target_id=target.id,
        status="queued",
        triggered_by="manual",
        triggered_by_user_id=user.id,
    )
    await session.commit()
    await session.refresh(scan)
    return ScanRead.model_validate(scan)


@router.get("/scans/{scan_id}", response_model=ScanRead)
async def get_scan(
    scan_id: uuid.UUID,
    _: Annotated[User, Depends(current_active_user)],
    repo: Annotated[ScanRepository, Depends(get_scan_repo)],
) -> ScanRead:
    """Return a single scan row, scoped to the caller's org."""
    scan = await repo.get(scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="scan_not_found")
    return ScanRead.model_validate(scan)


@router.get("/scans/{scan_id}/findings", response_model=list[FindingRead])
async def list_scan_findings(
    scan_id: uuid.UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
    user: Annotated[User, Depends(current_active_user)],
    scan_repo: Annotated[ScanRepository, Depends(get_scan_repo)],
    finding_repo: Annotated[FindingRepository, Depends(get_finding_repo)],  # noqa: ARG001
    severity: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[FindingRead]:
    """List findings for ``scan_id``, optionally filtered by severity."""
    if await scan_repo.get(scan_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="scan_not_found")

    stmt = (
        select(Finding)
        .where(
            Finding.organization_id == user.organization_id,
            Finding.scan_id == scan_id,
        )
        .order_by(Finding.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity)
    result = await session.execute(stmt)
    return [FindingRead.model_validate(f) for f in result.scalars().all()]


@router.post("/scans/{scan_id}/cancel", response_model=ScanRead)
async def cancel_scan(
    scan_id: uuid.UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
    _: Annotated[User, Depends(require_writer)],
    repo: Annotated[ScanRepository, Depends(get_scan_repo)],
) -> ScanRead:
    """Cancel a queued scan. Already-running/done scans are a no-op."""
    scan = await repo.get(scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="scan_not_found")
    if scan.status == "queued":
        scan.status = "cancelled"
        await session.commit()
        await session.refresh(scan)
    return ScanRead.model_validate(scan)


# Re-export for use in tests / docs.
_ = func  # silence unused-import linter for sqlalchemy.func; kept for future use
