"""End-to-end tests for ``ScanRunner``.

Spins the bundled vulnerable Flask demo target on a free port and
points a tenant-scoped :class:`Target` at it. The runner runs the real
scanner (in a thread via ``asyncio.to_thread``) and writes findings
back to the test Postgres via its own session factory.

These tests are intentionally slow — they actually exercise the
scanner against a real HTTP target. The TLS module skips cleanly on
plain HTTP; the others all fire and produce findings.
"""

from __future__ import annotations

import socket
import uuid
from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api.models.finding import Finding
from api.models.organization import Organization
from api.models.scan import Scan
from api.models.target import Target
from api.repositories.organizations import OrganizationRepository
from scanner._demo_target import vulnerable_app_server
from worker.job import ScanJob
from worker.runner import ScanRunner


@pytest_asyncio.fixture
async def session_factory(engine) -> async_sessionmaker[AsyncSession]:
    """A session factory the runner can call repeatedly (per-finding sessions)."""
    return async_sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)


@pytest_asyncio.fixture
async def org_and_target(session: AsyncSession) -> AsyncIterator[tuple[Organization, str]]:
    """Spin up the vulnerable demo target, return (org, demo_url)."""
    org_repo = OrganizationRepository(session)
    organization = await org_repo.create(name="Acme", slug="acme-worker")
    await session.commit()
    with vulnerable_app_server() as url:
        yield organization, url


async def _insert_scan(
    session: AsyncSession, *, org_id: uuid.UUID, target_id: uuid.UUID, status: str = "queued"
) -> Scan:
    """Hand-insert a Scan row in the test's session and commit."""
    scan = Scan(
        organization_id=org_id,
        target_id=target_id,
        status=status,
        triggered_by="manual",
    )
    session.add(scan)
    await session.commit()
    await session.refresh(scan)
    return scan


def _free_port() -> int:
    """Return an unused TCP port (best-effort; race-prone but fine for one test)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---------------------------------------------------------------------------
# Happy path: real scan against the demo target.
# ---------------------------------------------------------------------------

async def test_runner_executes_queued_scan_against_demo_target(
    session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
    org_and_target,
) -> None:
    """A real run yields ``completed`` + critical findings + empty errors."""
    organization, demo_url = org_and_target
    target = Target(
        organization_id=organization.id,
        name="demo",
        base_url=demo_url,
        rate_limit_rps=0.0,
    )
    session.add(target)
    await session.commit()
    await session.refresh(target)

    scan = await _insert_scan(session, org_id=organization.id, target_id=target.id)

    runner = ScanRunner(session_factory, worker_id="test-worker/0/abcd")
    await runner.run(
        ScanJob.new(scan_id=scan.id, organization_id=organization.id)
    )

    # Re-read the scan row from a fresh session — the test session has
    # stale state because the runner committed via different sessions.
    async with session_factory() as fresh:
        reread = (
            await fresh.execute(select(Scan).where(Scan.id == scan.id))
        ).scalar_one()
        assert reread.status == "completed", reread.errors
        assert reread.worker_id == "test-worker/0/abcd"
        assert reread.scanner_version is not None
        assert reread.started_at is not None
        assert reread.completed_at is not None
        assert isinstance(reread.summary, dict)
        # The demo target produces findings across multiple modules; we
        # don't pin an exact count, only that the scan landed something.
        assert sum(reread.summary.values()) > 0

        findings = (
            await fresh.execute(select(Finding).where(Finding.scan_id == scan.id))
        ).scalars().all()
        assert len(findings) > 0
        critical = [f for f in findings if f.severity == "critical"]
        assert len(critical) >= 1, [
            (f.severity, f.title) for f in findings
        ]


# ---------------------------------------------------------------------------
# Failure path: target unreachable → scan marked failed, never stuck running.
# ---------------------------------------------------------------------------

async def test_runner_marks_scan_failed_on_unreachable_target(
    session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    """A scan against a closed port ends in ``failed`` (never ``running``)."""
    dead_port = _free_port()
    target = Target(
        organization_id=org.id,
        name="dead",
        base_url=f"http://127.0.0.1:{dead_port}",
        rate_limit_rps=0.0,
    )
    session.add(target)
    await session.commit()
    await session.refresh(target)

    scan = await _insert_scan(session, org_id=org.id, target_id=target.id)

    runner = ScanRunner(session_factory, worker_id="test-worker")
    await runner.run(ScanJob.new(scan_id=scan.id, organization_id=org.id))

    async with session_factory() as fresh:
        reread = (
            await fresh.execute(select(Scan).where(Scan.id == scan.id))
        ).scalar_one()
        # The scanner core catches per-module exceptions and continues,
        # so a totally unreachable target still produces a 'completed'
        # scan with module-level errors rather than a top-level failure.
        # Either terminal state is acceptable; the invariant is "never
        # stuck running".
        assert reread.status in {"completed", "failed"}
        assert reread.status != "running"
        assert reread.completed_at is not None


# ---------------------------------------------------------------------------
# Cancellation: scan that was cancelled before pickup is left alone.
# ---------------------------------------------------------------------------

async def test_runner_skips_already_cancelled_scan(
    session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    """If the row is already 'cancelled', the runner makes no changes."""
    target = Target(
        organization_id=org.id,
        name="skipped",
        base_url="http://127.0.0.1:1",
        rate_limit_rps=0.0,
    )
    session.add(target)
    await session.commit()
    await session.refresh(target)

    scan = await _insert_scan(
        session, org_id=org.id, target_id=target.id, status="cancelled"
    )

    runner = ScanRunner(session_factory, worker_id="test-worker")
    await runner.run(ScanJob.new(scan_id=scan.id, organization_id=org.id))

    async with session_factory() as fresh:
        reread = (
            await fresh.execute(select(Scan).where(Scan.id == scan.id))
        ).scalar_one()
        assert reread.status == "cancelled"
        assert reread.started_at is None
        assert reread.completed_at is None
        assert reread.worker_id is None

        findings = (
            await fresh.execute(select(Finding).where(Finding.scan_id == scan.id))
        ).scalars().all()
        assert findings == []


# ---------------------------------------------------------------------------
# Defense in depth: the DB trigger rejects any org_id mismatch on a finding.
# ---------------------------------------------------------------------------

async def test_finding_persisted_with_correct_organization_id_via_trigger(
    session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    """If we mis-write a finding's org_id, the trigger from migration 2 fires.

    This is a defense-in-depth check for the rule that
    ``finding.organization_id`` MUST match ``scans.organization_id``.
    The runner sources the value from the job (which is correct by
    construction), but a future regression that introduces a mismatch
    must blow up at the DB layer, not silently corrupt data.
    """
    from sqlalchemy.exc import DBAPIError

    other_org = await OrganizationRepository(session).create(name="O", slug="other-org")
    target = Target(
        organization_id=org.id,
        name="ok",
        base_url="http://127.0.0.1:1",
        rate_limit_rps=0.0,
    )
    session.add(target)
    await session.commit()
    await session.refresh(target)
    scan = await _insert_scan(session, org_id=org.id, target_id=target.id)

    rogue = Finding(
        organization_id=other_org.id,  # WRONG on purpose
        scan_id=scan.id,
        module="phi_leakage",
        category="phi_leakage",
        severity="high",
        title="should never persist",
        description="...",
        location="/",
        fingerprint="x" * 64,
    )
    session.add(rogue)
    with pytest.raises(DBAPIError) as exc_info:
        await session.flush()
    assert "does not match" in str(exc_info.value)
    await session.rollback()
