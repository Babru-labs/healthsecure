"""``ScanJob`` — the unit of work moved across the queue.

The queue payload is intentionally tiny: just enough to look up the
authoritative row in Postgres. All scan state (target, status, modules,
findings) is stored in the database, never duplicated in Redis.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True, slots=True)
class ScanJob:
    """A pointer to a queued scan row, plus the enqueue timestamp."""

    scan_id: uuid.UUID
    organization_id: uuid.UUID
    enqueued_at: datetime

    def to_dict(self) -> dict[str, Any]:
        """JSON-friendly representation for the queue payload."""
        return {
            "scan_id": str(self.scan_id),
            "organization_id": str(self.organization_id),
            "enqueued_at": self.enqueued_at.isoformat(),
        }

    def to_json(self) -> bytes:
        """Serialize as UTF-8 JSON bytes (what we push onto Redis)."""
        return json.dumps(self.to_dict()).encode("utf-8")

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "ScanJob":
        """Rebuild a :class:`ScanJob` from its dict representation."""
        return cls(
            scan_id=uuid.UUID(payload["scan_id"]),
            organization_id=uuid.UUID(payload["organization_id"]),
            enqueued_at=datetime.fromisoformat(payload["enqueued_at"]),
        )

    @classmethod
    def from_json(cls, payload: bytes | str) -> "ScanJob":
        """Decode the bytes/str payload pulled off Redis."""
        if isinstance(payload, bytes):
            payload = payload.decode("utf-8")
        return cls.from_dict(json.loads(payload))

    @classmethod
    def new(cls, *, scan_id: uuid.UUID, organization_id: uuid.UUID) -> "ScanJob":
        """Convenience constructor that stamps ``enqueued_at`` to now."""
        return cls(
            scan_id=scan_id,
            organization_id=organization_id,
            enqueued_at=datetime.now(timezone.utc),
        )
