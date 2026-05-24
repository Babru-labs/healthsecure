"""Tests for the Redis-backed scan queue.

Backed by ``fakeredis.aioredis.FakeRedis`` so we don't need to run a
real Redis server. ``ScanQueue`` uses ``redis.asyncio`` calls that
``fakeredis`` reimplements bit-for-bit; if a behavior diverges the
fix belongs upstream, not in our wrapper.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone

import pytest
import pytest_asyncio
from fakeredis import aioredis as fake_aioredis

from worker.job import ScanJob
from worker.queue import QUEUE_KEY, ScanQueue


@pytest_asyncio.fixture
async def queue():
    """A queue backed by an empty in-process fakeredis."""
    client = fake_aioredis.FakeRedis()
    q = ScanQueue(client)
    yield q
    await client.flushdb()
    await client.aclose()


def _make_job() -> ScanJob:
    return ScanJob.new(scan_id=uuid.uuid4(), organization_id=uuid.uuid4())


async def test_enqueue_dequeue_roundtrip(queue: ScanQueue) -> None:
    """A job pushed in comes back out, equal-by-value."""
    job = _make_job()
    await queue.enqueue(job)
    dequeued = await queue.dequeue(timeout_seconds=1)
    assert dequeued is not None
    assert dequeued.scan_id == job.scan_id
    assert dequeued.organization_id == job.organization_id
    # Datetimes survive ISO roundtrip — both should be aware UTC.
    assert dequeued.enqueued_at == job.enqueued_at


async def test_dequeue_timeout_returns_none(queue: ScanQueue) -> None:
    """An empty queue returns ``None`` after the timeout — no exception."""
    result = await queue.dequeue(timeout_seconds=1)
    assert result is None


async def test_pending_count(queue: ScanQueue) -> None:
    """``pending_count`` matches the number of enqueued jobs."""
    assert await queue.pending_count() == 0
    await queue.enqueue(_make_job())
    await queue.enqueue(_make_job())
    assert await queue.pending_count() == 2
    await queue.dequeue(timeout_seconds=1)
    assert await queue.pending_count() == 1


async def test_dequeue_order_is_lifo(queue: ScanQueue) -> None:
    """LPUSH + BLPOP gives LIFO. Document the choice via a test.

    If we ever flip to FIFO (RPUSH + BLPOP or LPUSH + BRPOP), this
    test should fail and force a deliberate decision.
    """
    first = _make_job()
    second = _make_job()
    await queue.enqueue(first)
    await queue.enqueue(second)
    out = await queue.dequeue(timeout_seconds=1)
    assert out is not None and out.scan_id == second.scan_id


async def test_queue_key_is_namespaced() -> None:
    """The queue key uses our project prefix — no risk of clobbering other apps."""
    assert QUEUE_KEY.startswith("healthsecure:")


def test_scanjob_roundtrip_json() -> None:
    """``ScanJob`` serializes to JSON bytes and back exactly."""
    job = ScanJob(
        scan_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        enqueued_at=datetime.now(timezone.utc),
    )
    blob = job.to_json()
    restored = ScanJob.from_json(blob)
    assert restored == job


# Keep pytest from emitting unused-import warnings on local helpers.
_ = (pytest, asyncio)
