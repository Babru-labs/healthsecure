"""``POST /signup`` — create an organization + its first user (owner).

FastAPI-Users' built-in ``/register`` route doesn't know about
organizations. Rather than try to override every hook to wedge org
creation in, we own the full flow here and use FastAPI-Users only for
password hashing and JWT issuance.

Invitation-based signup (joining an existing org) is a later prompt.
"""

from __future__ import annotations

import re
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi_users.exceptions import InvalidPasswordException
from fastapi_users.password import PasswordHelper
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.backend import get_jwt_strategy
from api.auth.manager import UserManager, get_user_manager
from api.auth.schemas import UserRead
from api.db import get_db
from api.models.user import User
from api.repositories.organizations import OrganizationRepository
from api.schemas.organizations import OrganizationRead

router = APIRouter(tags=["auth"])

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*[a-z0-9]$")
_password_helper = PasswordHelper()


class SignupRequest(BaseModel):
    """Body for POST /signup."""

    model_config = ConfigDict(str_strip_whitespace=True)

    email: EmailStr
    password: str = Field(min_length=1)
    organization_name: str = Field(min_length=1, max_length=255)
    organization_slug: str = Field(min_length=2, max_length=63)


class SignupResponse(BaseModel):
    """Response body — user, org, and the JWT for immediate login."""

    user: UserRead
    organization: OrganizationRead
    access_token: str
    token_type: str = "bearer"


@router.post(
    "/signup",
    response_model=SignupResponse,
    status_code=status.HTTP_201_CREATED,
)
async def signup(
    body: SignupRequest,
    session: Annotated[AsyncSession, Depends(get_db)],
    user_manager: Annotated[UserManager, Depends(get_user_manager)],
) -> SignupResponse:
    """Create an organization and its first user (role=owner)."""
    if not _SLUG_RE.match(body.organization_slug):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="organization_slug_invalid",
        )

    # Password rules run before any DB work so we don't half-create an org.
    try:
        await user_manager.validate_password(body.password, body)  # type: ignore[arg-type]
    except InvalidPasswordException as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=exc.reason,
        ) from exc

    org_repo = OrganizationRepository(session)
    if await org_repo.get_by_slug(body.organization_slug) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="organization_slug_taken",
        )

    existing_user = await user_manager.user_db.get_by_email(body.email)
    if existing_user is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="email_taken",
        )

    organization = await org_repo.create(
        name=body.organization_name,
        slug=body.organization_slug,
        plan="free",
        is_active=True,
    )

    user = User(
        id=uuid.uuid4(),
        email=body.email,
        hashed_password=_password_helper.hash(body.password),
        is_active=True,
        is_verified=False,
        is_superuser=False,
        organization_id=organization.id,
        role="owner",
    )
    session.add(user)
    try:
        await session.commit()
    except Exception:
        await session.rollback()
        raise
    await session.refresh(user)
    await session.refresh(organization)

    token = await get_jwt_strategy().write_token(user)

    return SignupResponse(
        user=UserRead.model_validate(user),
        organization=OrganizationRead.model_validate(organization),
        access_token=token,
        token_type="bearer",
    )


__all__ = ["router", "SignupRequest", "SignupResponse"]
