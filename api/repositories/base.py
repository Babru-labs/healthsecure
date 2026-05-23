"""Tenant-scoped repository base class.

The constructor REQUIRES an ``organization_id``. There is no way to
instantiate a repository "globally" — every query is implicitly filtered
by tenant. This is the core defense against cross-tenant data leaks.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any, Generic, TypeVar

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.models.base import Base

ModelT = TypeVar("ModelT", bound=Base)


class BaseRepository(Generic[ModelT]):
    """Base class for tenant-scoped repositories.

    Subclasses set :attr:`model` to a concrete SQLAlchemy model whose
    table has an ``organization_id`` column. Every query issued through
    this base is filtered by ``self.organization_id``.
    """

    model: type[ModelT]

    def __init__(self, session: AsyncSession, organization_id: uuid.UUID) -> None:
        """Bind this repository to one tenant for its entire lifetime."""
        if not isinstance(organization_id, uuid.UUID):
            raise TypeError("organization_id must be a uuid.UUID")
        self.session = session
        self._organization_id = organization_id

    @property
    def organization_id(self) -> uuid.UUID:
        """The tenant this repository is bound to. Immutable."""
        return self._organization_id

    async def get(self, id: uuid.UUID) -> ModelT | None:
        """Return the row with ``id`` if it belongs to this tenant."""
        stmt = select(self.model).where(
            self.model.id == id,  # type: ignore[attr-defined]
            self.model.organization_id == self._organization_id,  # type: ignore[attr-defined]
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def list(self, **filters: Any) -> Sequence[ModelT]:
        """List rows for this tenant, optionally narrowed by ``filters``.

        ``filters`` are applied as equality predicates against model
        columns of the same name. Unknown column names raise
        ``AttributeError`` rather than silently being ignored.
        """
        stmt = select(self.model).where(
            self.model.organization_id == self._organization_id,  # type: ignore[attr-defined]
        )
        for column, value in filters.items():
            if not hasattr(self.model, column):
                raise AttributeError(f"{self.model.__name__} has no column {column!r}")
            stmt = stmt.where(getattr(self.model, column) == value)
        result = await self.session.execute(stmt)
        return result.scalars().all()

    async def create(self, **values: Any) -> ModelT:
        """Create a new row, forcing ``organization_id`` to this tenant.

        Any ``organization_id`` passed in ``values`` is overridden — the
        repository's bound tenant is authoritative.
        """
        values["organization_id"] = self._organization_id
        instance = self.model(**values)
        self.session.add(instance)
        await self.session.flush()
        await self.session.refresh(instance)
        return instance
