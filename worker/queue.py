"""Redis-backed scan job queue.

Thin wrapper around a single Redis list — no Celery/RQ/Arq. The API
calls :meth:`ScanQueue.enqueue` from request handlers; the worker calls
:meth:`ScanQueue.dequeue` in a loop. Both ends hold their own ``Redis``
client and never share state in-process.

Queue semantics: LPUSH on enqueue + BLPOP on dequeue → LIFO. This is
what the project spec calls for; if cross-tenant fairness becomes
important, switch dequeue to BRPOP for FIFO.
"""

from __future__ import annotations

from redis import asyncio as redis_asyncio

from worker.job import ScanJob

QUEUE_KEY: str = "healthsecure:scan_queue"


class ScanQueue:
    """Async, single-process scan queue backed by one Redis list."""

    def __init__(self, client: redis_asyncio.Redis) -> None:
        """Bind to an already-constructed async Redis client.

        The queue does not assume ownership of the client by default.
        Use :meth:`from_url` when you want the queue to manage the
        client's lifetime (the worker loop and FastAPI dep both do).
        """
        self._client = client
        self._owns_client = False

    @classmethod
    def from_url(cls, redis_url: str) -> "ScanQueue":
        """Construct a queue with a newly-built Redis client.

        ``close()`` will tear down the underlying client.
        """
        client = redis_asyncio.Redis.from_url(redis_url, decode_responses=False)
        q = cls(client)
        q._owns_client = True
        return q

    async def enqueue(self, job: ScanJob) -> None:
        """Push a job onto the queue. Returns once Redis has acknowledged."""
        await self._client.lpush(QUEUE_KEY, job.to_json())

    async def dequeue(self, timeout_seconds: int = 30) -> ScanJob | None:
        """Block up to ``timeout_seconds`` for the next job. ``None`` on timeout.

        The timeout lets the worker loop wake periodically to check its
        shutdown flag — never block forever, even when idle.
        """
        result = await self._client.blpop([QUEUE_KEY], timeout=timeout_seconds)
        if result is None:
            return None
        _, payload = result
        return ScanJob.from_json(payload)

    async def pending_count(self) -> int:
        """How many jobs are queued right now. Cheap; used by /healthz."""
        return int(await self._client.llen(QUEUE_KEY))

    async def close(self) -> None:
        """Release the Redis client if we own it. Idempotent."""
        if self._owns_client:
            await self._client.aclose()
            self._owns_client = False
