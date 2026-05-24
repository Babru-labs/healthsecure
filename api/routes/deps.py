"""Route-layer dependencies.

Each repo factory injects the *current user's* organization_id into the
repository it returns. This is how tenant isolation is enforced at the
route boundary: a handler that depends on ``get_target_repo`` literally
cannot operate on another tenant's targets — there is no escape hatch.

``get_scan_queue`` returns a process-wide singleton ScanQueue, lazily
constructed on first use. Tests override it via
``app.dependency_overrides[get_scan_queue]``.
"""

from __future__ import annotations

from fastapi import Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth.deps import current_active_user
from api.config import get_settings
from api.db import get_db
from api.models.user import User
from api.repositories.findings import FindingRepository
from api.repositories.organizations import OrganizationRepository
from api.repositories.scans import ScanRepository
from api.repositories.targets import TargetRepository
from worker.queue import ScanQueue


async def get_target_repo(
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_db),
) -> TargetRepository:
    """Tenant-scoped ``TargetRepository`` bound to the caller's org."""
    return TargetRepository(session, user.organization_id)


async def get_scan_repo(
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_db),
) -> ScanRepository:
    """Tenant-scoped ``ScanRepository`` bound to the caller's org."""
    return ScanRepository(session, user.organization_id)


async def get_finding_repo(
    user: User = Depends(current_active_user),
    session: AsyncSession = Depends(get_db),
) -> FindingRepository:
    """Tenant-scoped ``FindingRepository`` bound to the caller's org."""
    return FindingRepository(session, user.organization_id)


async def get_organization_repo(
    session: AsyncSession = Depends(get_db),
) -> OrganizationRepository:
    """Unscoped ``OrganizationRepository`` — the tenant resolver."""
    return OrganizationRepository(session)


_scan_queue: ScanQueue | None = None


def get_scan_queue() -> ScanQueue:
    """Return the process-wide :class:`ScanQueue` (built on first call).

    Lifetime is the process; the Redis client inside the queue is
    cleaned up at interpreter shutdown via its own ``__del__``. We
    don't close it from a FastAPI shutdown hook because the queue is
    also imported by the worker — keeping the lifecycle owned by the
    process keeps both call sites symmetric.
    """
    global _scan_queue
    if _scan_queue is None:
        _scan_queue = ScanQueue.from_url(get_settings().redis_url)
    return _scan_queue


def require_role(*allowed: str):
    """Build a dependency that 403s unless ``user.role`` is in ``allowed``."""

    async def dep(user: User = Depends(current_active_user)) -> User:
        if user.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="insufficient_role",
            )
        return user

    return dep


# A "writer" is anyone who isn't a viewer (i.e., can create/update/delete
# org resources). An "owner" can also rename the organization itself.
require_writer = require_role("owner", "admin", "member")
require_owner_or_admin = require_role("owner", "admin")
require_owner = require_role("owner")
