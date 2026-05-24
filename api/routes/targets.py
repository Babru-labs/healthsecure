"""``/targets`` routes — tenant-scoped CRUD for scan targets.

The ``auth_token`` is plaintext on input and encrypted with the project
Fernet key at rest. Responses NEVER include the token (plain or
encrypted) — only the boolean ``auth_token_set``.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.deps import current_active_user
from api.db import get_db
from api.models.user import User
from api.repositories.targets import TargetRepository
from api.routes.deps import get_target_repo, require_writer
from api.schemas.targets import TargetCreate, TargetRead, TargetUpdate
from api.security import encryption

router = APIRouter(tags=["targets"])

# Name of the per-org unique constraint on ``targets(organization_id, name)``.
# Lives alongside the model in api/models/target.py; pinned here so the route
# can recognise it in an IntegrityError without parsing free-form messages.
_TARGET_NAME_CONSTRAINT = "uq_targets_org_name"


def _is_duplicate_target_name(exc: IntegrityError) -> bool:
    """True iff this IntegrityError is the per-org name uniqueness violation.

    asyncpg surfaces a ``constraint_name`` attribute on its underlying
    ``UniqueViolationError``; we prefer that and fall back to a substring
    check on the string form for other drivers.
    """
    orig = exc.orig
    constraint = getattr(orig, "constraint_name", None)
    if constraint == _TARGET_NAME_CONSTRAINT:
        return True
    return _TARGET_NAME_CONSTRAINT in str(orig)


@router.get("/targets", response_model=list[TargetRead])
async def list_targets(
    _: Annotated[User, Depends(current_active_user)],
    repo: Annotated[TargetRepository, Depends(get_target_repo)],
) -> list[TargetRead]:
    """List every target in the caller's organization."""
    targets = await repo.list()
    return [TargetRead.model_validate(t) for t in targets]


@router.post(
    "/targets",
    response_model=TargetRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_target(
    body: TargetCreate,
    session: Annotated[AsyncSession, Depends(get_db)],
    user: Annotated[User, Depends(require_writer)],
    repo: Annotated[TargetRepository, Depends(get_target_repo)],
) -> TargetRead:
    """Create a new target. Encrypts ``auth_token`` if provided."""
    encrypted = encryption.encrypt(body.auth_token) if body.auth_token else None
    try:
        target = await repo.create(
            name=body.name,
            base_url=str(body.base_url),
            scope=body.scope,
            excluded_paths=body.excluded_paths,
            test_user_ids=body.test_user_ids,
            auth_header=body.auth_header,
            auth_token_encrypted=encrypted,
            auth_token_set=encrypted is not None,
            rate_limit_rps=body.rate_limit_rps,
            enabled_modules=body.enabled_modules,
            created_by_user_id=user.id,
        )
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        if _is_duplicate_target_name(exc):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="target_name_taken",
            ) from exc
        raise
    await session.refresh(target)
    return TargetRead.model_validate(target)


@router.get("/targets/{target_id}", response_model=TargetRead)
async def get_target(
    target_id: uuid.UUID,
    _: Annotated[User, Depends(current_active_user)],
    repo: Annotated[TargetRepository, Depends(get_target_repo)],
) -> TargetRead:
    """Get one target by id, scoped to the caller's org."""
    target = await repo.get(target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="target_not_found")
    return TargetRead.model_validate(target)


@router.patch("/targets/{target_id}", response_model=TargetRead)
async def update_target(
    target_id: uuid.UUID,
    body: TargetUpdate,
    session: Annotated[AsyncSession, Depends(get_db)],
    _: Annotated[User, Depends(require_writer)],
    repo: Annotated[TargetRepository, Depends(get_target_repo)],
) -> TargetRead:
    """Partial update. If ``auth_token`` is provided it is re-encrypted."""
    target = await repo.get(target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="target_not_found")

    fields = body.model_dump(exclude_unset=True)
    new_token = fields.pop("auth_token", None)
    if new_token is not None:
        target.auth_token_encrypted = encryption.encrypt(new_token)
        target.auth_token_set = True
    if "base_url" in fields and fields["base_url"] is not None:
        fields["base_url"] = str(fields["base_url"])
    for column, value in fields.items():
        setattr(target, column, value)
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        if _is_duplicate_target_name(exc):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="target_name_taken",
            ) from exc
        raise
    await session.refresh(target)
    return TargetRead.model_validate(target)


@router.delete("/targets/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_target(
    target_id: uuid.UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
    _: Annotated[User, Depends(require_writer)],
    repo: Annotated[TargetRepository, Depends(get_target_repo)],
) -> None:
    """Delete a target. Cascades to its scans + findings."""
    target = await repo.get(target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="target_not_found")
    await session.delete(target)
    await session.commit()
