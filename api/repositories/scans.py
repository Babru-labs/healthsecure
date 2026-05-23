"""Scan repository (tenant-scoped)."""

from __future__ import annotations

from api.models.scan import Scan
from api.repositories.base import BaseRepository


class ScanRepository(BaseRepository[Scan]):
    """Tenant-scoped CRUD for ``Scan`` rows."""

    model = Scan
