"""SQLAlchemy model classes for the control-plane schema.

Importing this package eagerly registers every model on
``Base.metadata`` so that Alembic ``--autogenerate`` and test fixtures
both see the full schema.
"""

from api.models.api_key import ApiKey
from api.models.base import Base, TimestampMixin, UUIDMixin
from api.models.finding import Finding
from api.models.organization import Organization
from api.models.scan import Scan
from api.models.target import Target
from api.models.user import User

__all__ = [
    "ApiKey",
    "Base",
    "Finding",
    "Organization",
    "Scan",
    "Target",
    "TimestampMixin",
    "User",
    "UUIDMixin",
]
