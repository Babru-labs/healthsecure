"""Tests for the POST /scans → Redis-enqueue flow.

The route MUST commit the DB row before enqueuing — otherwise a
race-condition can leave the worker holding a job pointing at an
uncommitted scan. We verify both legs: enqueue succeeds and the
queue sees the job, and enqueue failures are swallowed (the API
still returns 201 with the row).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import pytest
import pytest_asyncio
from fakeredis import aioredis as fake_aioredis
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from api.db import get_db
from api.main import create_app
from api.routes.deps import get_scan_queue
from worker.queue import ScanQueue


@pytest_asyncio.fixture
async def fake_queue() -> AsyncIterator[ScanQueue]:
    """Real ``ScanQueue`` backed by fakeredis — same code path as prod."""
    client = fake_aioredis.FakeRedis()
    q = ScanQueue(client)
    yield q
    await client.flushdb()
    await client.aclose()


@pytest_asyncio.fixture
async def client(session: AsyncSession, fake_queue: ScanQueue) -> AsyncIterator[AsyncClient]:
    """API client with DB session + scan queue both overridden."""
    app = create_app()

    async def _override_get_db() -> AsyncIterator[AsyncSession]:
        yield session

    def _override_get_queue() -> ScanQueue:
        return fake_queue

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_scan_queue] = _override_get_queue

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()


async def _signup_and_create_target(client: AsyncClient) -> tuple[str, str]:
    """Helper: create an org + a target, return (token, target_id)."""
    sign = await client.post(
        "/signup",
        json={
            "email": "alice@example.com",
            "password": "ExamplePass1234",
            "organization_name": "Acme Health",
            "organization_slug": "acme",
        },
    )
    assert sign.status_code == 201, sign.text
    token = sign.json()["access_token"]
    target = await client.post(
        "/targets",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": "demo", "base_url": "http://localhost:8080"},
    )
    assert target.status_code == 201, target.text
    return token, target.json()["id"]


# ---------------------------------------------------------------------------
# Happy path: row committed, then enqueued.
# ---------------------------------------------------------------------------

async def test_create_scan_enqueues_job(
    client: AsyncClient, fake_queue: ScanQueue
) -> None:
    """POST /scans pushes a ScanJob with the new row's id onto the queue."""
    token, target_id = await _signup_and_create_target(client)

    assert await fake_queue.pending_count() == 0
    resp = await client.post(
        "/scans",
        headers={"Authorization": f"Bearer {token}"},
        json={"target_id": target_id},
    )
    assert resp.status_code == 201, resp.text
    scan_id = resp.json()["id"]

    assert await fake_queue.pending_count() == 1
    job = await fake_queue.dequeue(timeout_seconds=1)
    assert job is not None
    assert str(job.scan_id) == scan_id


# ---------------------------------------------------------------------------
# Failure path: enqueue raises, API still returns 201 with the row.
# ---------------------------------------------------------------------------

async def test_enqueue_failure_does_not_break_api_response(
    session: AsyncSession,
) -> None:
    """If the queue's ``enqueue`` raises, the scan row is still returned (201)."""

    class BrokenQueue:
        """Pretends to be a ScanQueue; only enqueue() is exercised here."""

        async def enqueue(self, _job: Any) -> None:
            raise RuntimeError("redis explosion")

    broken = BrokenQueue()

    app = create_app()

    async def _override_get_db() -> AsyncIterator[AsyncSession]:
        yield session

    def _override_get_queue() -> Any:
        return broken

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_scan_queue] = _override_get_queue

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        token, target_id = await _signup_and_create_target(c)
        resp = await c.post(
            "/scans",
            headers={"Authorization": f"Bearer {token}"},
            json={"target_id": target_id},
        )
        assert resp.status_code == 201, resp.text
        body = resp.json()
        assert body["status"] == "queued"
        assert body["target_id"] == target_id

    app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# Cancellation is by status transition, not by queue manipulation.
# ---------------------------------------------------------------------------

async def test_cancel_queued_scan_does_not_dequeue(
    client: AsyncClient, fake_queue: ScanQueue
) -> None:
    """Cancellation flips the row's status but leaves the job on the queue.

    The worker checks ``status == 'queued'`` on pickup and skips a
    cancelled job. Removing the job from Redis would require either
    LREM (expensive in big queues) or a separate cancellation set.
    Skip-on-pickup is the right level for our scale.
    """
    token, target_id = await _signup_and_create_target(client)
    create = await client.post(
        "/scans",
        headers={"Authorization": f"Bearer {token}"},
        json={"target_id": target_id},
    )
    scan_id = create.json()["id"]
    assert await fake_queue.pending_count() == 1

    cancel = await client.post(
        f"/scans/{scan_id}/cancel",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert cancel.status_code == 200
    assert cancel.json()["status"] == "cancelled"

    # The job is still in Redis; the runner will skip it on pickup.
    assert await fake_queue.pending_count() == 1


# Keep pytest happy when local fixtures are unused above.
_ = pytest
