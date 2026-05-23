"""Target repository (tenant-scoped)."""

from __future__ import annotations

from api.models.target import Target
from api.repositories.base import BaseRepository


class TargetRepository(BaseRepository[Target]):
    """Tenant-scoped CRUD for ``Target`` rows."""

    model = Target
