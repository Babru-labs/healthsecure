"""Tenant-scoped repository layer.

Every repository is constructed with a fixed ``organization_id`` so that
queries cannot accidentally leak across tenants.
"""

from api.repositories.api_keys import ApiKeyRepository
from api.repositories.base import BaseRepository
from api.repositories.findings import FindingRepository
from api.repositories.organizations import OrganizationRepository
from api.repositories.scans import ScanRepository
from api.repositories.targets import TargetRepository

__all__ = [
    "ApiKeyRepository",
    "BaseRepository",
    "FindingRepository",
    "OrganizationRepository",
    "ScanRepository",
    "TargetRepository",
]
