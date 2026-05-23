"""Finding repository (tenant-scoped)."""

from __future__ import annotations

from api.models.finding import Finding
from api.repositories.base import BaseRepository


class FindingRepository(BaseRepository[Finding]):
    """Tenant-scoped CRUD for ``Finding`` rows."""

    model = Finding
