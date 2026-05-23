"""API key repository (tenant-scoped)."""

from __future__ import annotations

from api.models.api_key import ApiKey
from api.repositories.base import BaseRepository


class ApiKeyRepository(BaseRepository[ApiKey]):
    """Tenant-scoped CRUD for ``ApiKey`` rows."""

    model = ApiKey
