"""``ScanRunner`` — drives one scan from claim to completion.

Lifecycle of :meth:`ScanRunner.run`:

  1. Open a session, look up the scan by id within the job's org.
  2. If the row isn't ``queued`` (e.g. it was cancelled before pickup),
     log and return — never touch a row mid-flight.
  3. Transition to ``running`` (sets started_at, worker_id) and commit
     so the dashboard sees the change immediately.
  4. Load the target row, decrypt the auth token, build a
     :class:`scanner.models.ScanTarget`.
  5. Run :class:`scanner.core.Scanner` in a worker thread via
     :func:`asyncio.to_thread` (the scanner is synchronous and blocking).
     Findings stream back through a thread-safe callback that schedules
     a per-finding DB write on the event loop and waits for it — so a
     stalled DB applies natural backpressure to the scanner.
  6. On success: ``completed``, populate ``modules_run``, ``errors``,
     ``summary``; on any exception: ``failed`` with the message in
     ``errors``. A scan is NEVER left in ``running`` state, even if the
     worker process crashes after this method returns (see the
     reconciliation TODO below for the crash-mid-scan case).
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import scanner as scanner_pkg
from api.models.finding import Finding as DbFinding
from api.models.scan import Scan
from api.models.target import Target
from api.security import encryption
from scanner.core import Scanner
from scanner.models import Finding as ScannerFinding
from scanner.models import ScanTarget
from scanner.utils.logging import get_logger
from worker.fingerprint import finding_fingerprint
from worker.job import ScanJob

log = get_logger("worker.runner")

SessionFactory = Callable[[], "async_sessionmaker.context"]  # type: ignore[name-defined]
# The factory is whatever you can call with no args and ``async with``
# enter to obtain an ``AsyncSession``. ``async_sessionmaker`` from
# SQLAlchemy fits this contract directly.

# How long a single finding write may take before we treat the scanner
# as outrunning the DB. Keeping this short means a wedged DB will
# surface in the scan errors quickly instead of silently stalling the
# worker for the entire run.
_PERSIST_TIMEOUT_SECONDS: float = 30.0


class ScanRunner:
    """Run one scan job to completion (or failure) against the DB."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        worker_id: str,
    ) -> None:
        """Capture the session factory + worker id. No network here."""
        self._session_factory = session_factory
        self._worker_id = worker_id

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    async def run(self, job: ScanJob) -> None:
        """Run one scan to terminal state. Never raises."""
        log.info(
            "scan.pickup worker=%s scan=%s org=%s",
            self._worker_id, job.scan_id, job.organization_id,
        )

        claimed = await self._claim(job)
        if claimed is None:
            return  # already cancelled / running / done — leave it alone

        scan_id, target_id, scan_target = claimed

        # Capture the running loop for the cross-thread callback bridge.
        loop = asyncio.get_running_loop()

        errors: list[str] = []
        completed = False
        result_summary: dict[str, Any] = {}
        modules_run: list[str] = []

        try:
            def _on_finding(module_name: str, finding: ScannerFinding) -> None:
                """Called from the scanner thread. Block until the DB write lands."""
                future = asyncio.run_coroutine_threadsafe(
                    self._persist_finding(
                        scan_id=scan_id,
                        organization_id=job.organization_id,
                        module_name=module_name,
                        finding=finding,
                    ),
                    loop,
                )
                future.result(timeout=_PERSIST_TIMEOUT_SECONDS)

            scanner_obj = Scanner()
            result = await asyncio.to_thread(
                scanner_obj.scan,
                scan_target,
                on_finding=_on_finding,
            )

            modules_run = list(result.modules_run)
            errors = list(result.errors)
            result_summary = result.counts()
            completed = True
        except Exception as exc:  # noqa: BLE001
            # ANY exception lands here — connection refused, DNS failure,
            # programming bug in a module, DB timeout from the persist
            # path, etc. The scan does NOT stay running.
            log.exception("scan.error scan=%s: %r", scan_id, exc)
            errors.append(f"runner: {exc!r}")

        await self._finalize(
            scan_id=scan_id,
            status="completed" if completed else "failed",
            modules_run=modules_run,
            errors=errors,
            summary=result_summary,
        )

        log.info(
            "scan.done worker=%s scan=%s status=%s findings_by_severity=%s errors=%d",
            self._worker_id,
            scan_id,
            "completed" if completed else "failed",
            result_summary,
            len(errors),
        )

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    async def _claim(
        self, job: ScanJob
    ) -> tuple[uuid.UUID, uuid.UUID, ScanTarget] | None:
        """Atomically move the scan from queued→running. Returns the loaded data.

        Returns ``None`` if the scan was cancelled/missing/already
        picked up. The caller should NOT touch the row in that case.
        """
        # MULTI-WORKER RACE WARNING
        #
        # This claim is safe ONLY because BLPOP guarantees each job is delivered
        # to exactly one worker. If we ever:
        #   - Add a non-BLPOP job source (cron-style scheduled scans, retries, etc)
        #   - Run multiple workers in parallel (current deployment is 1 worker)
        #   - Re-enqueue stuck jobs via a reconciliation sweep
        # then two workers can race here on the same scan_id and both flip
        # status='running' simultaneously, producing duplicate findings.
        #
        # Fix when needed: SELECT scans.* FROM scans WHERE id = :id FOR UPDATE
        # at the start of this method, inside the existing transaction.
        async with self._session_factory() as session:
            scan = (
                await session.execute(
                    select(Scan).where(
                        Scan.id == job.scan_id,
                        Scan.organization_id == job.organization_id,
                    )
                )
            ).scalar_one_or_none()
            if scan is None:
                log.warning("scan.missing scan=%s", job.scan_id)
                return None
            if scan.status != "queued":
                log.info(
                    "scan.skipped scan=%s status=%s (not queued)",
                    job.scan_id,
                    scan.status,
                )
                return None

            target = (
                await session.execute(select(Target).where(Target.id == scan.target_id))
            ).scalar_one_or_none()
            if target is None:
                # The target was deleted between enqueue and pickup. Mark
                # the scan failed within this same transaction so we don't
                # leave it as 'queued'.
                scan.status = "failed"
                scan.completed_at = datetime.now(timezone.utc)
                scan.errors = ["runner: target was deleted before pickup"]
                await session.commit()
                return None

            scan.status = "running"
            scan.started_at = datetime.now(timezone.utc)
            scan.worker_id = self._worker_id
            scan.scanner_version = scanner_pkg.__version__
            await session.commit()

            scan_target = self._build_scan_target(target)
            return scan.id, target.id, scan_target

    @staticmethod
    def _build_scan_target(target: Target) -> ScanTarget:
        """Translate the DB target into the scanner's input dataclass."""
        auth_token: str | None = None
        if target.auth_token_encrypted is not None:
            auth_token = encryption.decrypt(target.auth_token_encrypted)
        return ScanTarget(
            url=target.base_url,
            auth_token=auth_token,
            auth_header=target.auth_header,
            scope=list(target.scope or []),
            excluded_paths=list(target.excluded_paths or []),
            test_user_ids=list(target.test_user_ids or []),
            rate_limit_rps=target.rate_limit_rps,
        )

    async def _persist_finding(
        self,
        *,
        scan_id: uuid.UUID,
        organization_id: uuid.UUID,
        module_name: str,
        finding: ScannerFinding,
    ) -> None:
        """Write one finding in its own short-lived session. Per-finding commit."""
        async with self._session_factory() as session:
            row = DbFinding(
                # organization_id is sourced from the JOB, not the
                # scanner Finding — the trigger from migration
                # debb64caef2a also enforces a match against
                # scans.organization_id as defense in depth.
                organization_id=organization_id,
                scan_id=scan_id,
                module=module_name,
                category=finding.category.value,
                severity=finding.severity.label,
                title=finding.title,
                description=finding.description,
                location=finding.location,
                evidence=finding.evidence or "",
                remediation=finding.remediation or "",
                compliance=finding.compliance.to_dict(),
                cwe=finding.cwe or None,
                owasp=finding.owasp or None,
                references=list(finding.references or []),
                fingerprint=finding_fingerprint(module_name, finding.title, finding.location),
                status="open",
            )
            session.add(row)
            await session.commit()

    async def _finalize(
        self,
        *,
        scan_id: uuid.UUID,
        status: str,
        modules_run: list[str],
        errors: list[str],
        summary: dict[str, Any],
    ) -> None:
        """Move the scan into a terminal state (``completed`` or ``failed``)."""
        async with self._session_factory() as session:
            scan = (
                await session.execute(select(Scan).where(Scan.id == scan_id))
            ).scalar_one_or_none()
            if scan is None:  # pragma: no cover -- only happens under hard delete
                return
            scan.status = status
            scan.completed_at = datetime.now(timezone.utc)
            scan.modules_run = modules_run
            scan.errors = errors
            scan.summary = summary
            await session.commit()
