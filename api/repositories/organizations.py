"""Organization repository.

The Organization model is the one exception to the tenant-scoped
pattern: callers can look up an organization by slug WITHOUT an existing
org context, because login flows need to resolve which tenant the user
belongs to before any session is established. Once the org is resolved,
all subsequent repository calls use the tenant-scoped pattern.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.models.organization import Organization


class OrganizationRepository:
    """Lookup and create operations for ``Organization`` rows.

    Unlike other repositories, this one is not bound to a tenant — it IS
    the tenant resolver.
    """

    def __init__(self, session: AsyncSession) -> None:
        """Bind to an async session."""
        self.session = session

    async def get(self, id: uuid.UUID) -> Organization | None:
        """Return the organization with ``id`` or ``None``."""
        return await self.session.get(Organization, id)

    async def get_by_slug(self, slug: str) -> Organization | None:
        """Return the organization with ``slug`` or ``None``.

        Used during login and signup before a session is established.
        """
        stmt = select(Organization).where(Organization.slug == slug)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def create(self, **values: Any) -> Organization:
        """Create a new organization."""
        org = Organization(**values)
        self.session.add(org)
        await self.session.flush()
        await self.session.refresh(org)
        return org
