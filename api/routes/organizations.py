"""Routes for the caller's organization and self-profile."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.deps import current_active_user
from api.auth.schemas import UserRead
from api.db import get_db
from api.models.user import User
from api.repositories.organizations import OrganizationRepository
from api.routes.deps import get_organization_repo, require_owner
from api.schemas.organizations import MeResponse, OrganizationRead, OrganizationUpdate

router = APIRouter(tags=["organizations"])


@router.get("/me", response_model=MeResponse)
async def read_me(
    user: Annotated[User, Depends(current_active_user)],
    org_repo: Annotated[OrganizationRepository, Depends(get_organization_repo)],
) -> MeResponse:
    """Return the current user and their organization."""
    org = await org_repo.get(user.organization_id)
    if org is None:  # pragma: no cover -- enforced by FK
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="organization_not_found")
    return MeResponse(
        user=UserRead.model_validate(user),
        organization=OrganizationRead.model_validate(org),
    )


@router.get("/organizations/current", response_model=OrganizationRead)
async def read_current_organization(
    user: Annotated[User, Depends(current_active_user)],
    org_repo: Annotated[OrganizationRepository, Depends(get_organization_repo)],
) -> OrganizationRead:
    """Return the caller's organization."""
    org = await org_repo.get(user.organization_id)
    if org is None:  # pragma: no cover
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="organization_not_found")
    return OrganizationRead.model_validate(org)


@router.patch("/organizations/current", response_model=OrganizationRead)
async def update_current_organization(
    body: OrganizationUpdate,
    session: Annotated[AsyncSession, Depends(get_db)],
    user: Annotated[User, Depends(require_owner)],
    org_repo: Annotated[OrganizationRepository, Depends(get_organization_repo)],
) -> OrganizationRead:
    """Owner-only: update organization fields."""
    org = await org_repo.get(user.organization_id)
    if org is None:  # pragma: no cover
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="organization_not_found")
    if body.name is not None:
        org.name = body.name
    await session.commit()
    await session.refresh(org)
    return OrganizationRead.model_validate(org)
