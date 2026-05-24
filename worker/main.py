"""Worker process entry point.

Polls the Redis queue in a loop, hands each :class:`ScanJob` to a
:class:`ScanRunner`. One worker process = one async loop = strictly
serial scan execution. Spin up multiple processes (each with its own
worker id) to run scans in parallel — there's no in-process pool.

Signals: SIGTERM / SIGINT trigger a clean shutdown by setting an
``asyncio.Event``. The dequeue call uses a short timeout so the loop
wakes regularly to observe the flag; if a scan is in progress when the
signal arrives, we let it finish before exiting (no torn writes).
"""

from __future__ import annotations

import asyncio
import os
import secrets
import signal
import socket

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from api.config import get_settings
from scanner.utils.logging import configure as configure_logging
from scanner.utils.logging import get_logger
from worker.queue import ScanQueue
from worker.runner import ScanRunner

log = get_logger("worker.main")

_DEQUEUE_TIMEOUT_SECONDS: int = 10


def _build_worker_id() -> str:
    """Return ``hostname/pid/<4 hex bytes>`` — unique per process, traceable."""
    return f"{socket.gethostname()}/{os.getpid()}/{secrets.token_hex(4)}"


async def _run_loop() -> None:
    """Main async entry: build deps, install signal handlers, loop."""
    settings = get_settings()
    worker_id = _build_worker_id()

    engine = create_async_engine(str(settings.database_url), pool_pre_ping=True, future=True)
    session_factory: async_sessionmaker = async_sessionmaker(
        bind=engine, expire_on_commit=False, autoflush=False
    )
    queue = ScanQueue.from_url(settings.redis_url)
    runner = ScanRunner(session_factory, worker_id)

    shutdown = asyncio.Event()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, shutdown.set)
        except NotImplementedError:  # pragma: no cover -- e.g. on Windows
            pass

    log.info("worker.start worker_id=%s redis=%s", worker_id, settings.redis_url)

    try:
        while not shutdown.is_set():
            try:
                job = await queue.dequeue(timeout_seconds=_DEQUEUE_TIMEOUT_SECONDS)
            except Exception:  # noqa: BLE001 -- backoff on any queue error
                log.exception("worker.dequeue_error")
                await asyncio.sleep(1)
                continue

            if job is None:
                continue

            try:
                await runner.run(job)
            except Exception:  # noqa: BLE001 -- runner.run already catches; defense in depth
                log.exception("worker.runner_unexpected scan=%s", job.scan_id)
                await asyncio.sleep(1)
    finally:
        log.info("worker.stop worker_id=%s", worker_id)
        await queue.close()
        await engine.dispose()


def run() -> None:
    """Console-script entry: install logging, run the async loop until stopped."""
    configure_logging()
    asyncio.run(_run_loop())


if __name__ == "__main__":
    run()
