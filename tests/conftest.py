"""Shared pytest fixtures for the api/ test suite.

Spins up a single Postgres container for the session, applies the
declarative schema with ``Base.metadata.create_all``, and provides a
function-scoped session that's truncated between tests. API tests
additionally override :func:`api.db.get_db` so route handlers share
the same connection as the test, ensuring inserts are observable.

Env vars (``ENCRYPTION_KEY``, ``JWT_SECRET``, ``DATABASE_URL``) are
seeded at module import time — before any ``api.*`` package is imported
anywhere — so :class:`api.config.Settings` constructs successfully.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from cryptography.fernet import Fernet

os.environ.setdefault("ENCRYPTION_KEY", Fernet.generate_key().decode("utf-8"))
os.environ.setdefault("JWT_SECRET", "test-jwt-secret-not-used-in-prod")
os.environ.setdefault(
    "DATABASE_URL",
    "postgresql+asyncpg://postgres:postgres@localhost:5432/healthsecure_dev",
)

from sqlalchemy import text  # noqa: E402
from sqlalchemy.ext.asyncio import (  # noqa: E402
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from testcontainers.postgres import PostgresContainer  # noqa: E402

from api.models import Base, Organization  # noqa: E402
from api.repositories.organizations import OrganizationRepository  # noqa: E402

# Match the DB trigger from migration debb64caef2a so the test schema
# behaves like production.
_TRIGGER_FN_SQL = """
CREATE OR REPLACE FUNCTION check_finding_org_matches_scan()
RETURNS TRIGGER AS $$
DECLARE
    scan_org_id UUID;
BEGIN
    SELECT organization_id INTO scan_org_id
    FROM scans WHERE id = NEW.scan_id;

    IF scan_org_id IS NULL THEN
        RAISE EXCEPTION 'scan % does not exist', NEW.scan_id;
    END IF;

    IF NEW.organization_id != scan_org_id THEN
        RAISE EXCEPTION 'finding.organization_id (%) does not match scans.organization_id (%) for scan %',
            NEW.organization_id, scan_org_id, NEW.scan_id;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
"""

_TRIGGER_SQL = """
CREATE TRIGGER trg_findings_org_matches_scan
BEFORE INSERT OR UPDATE OF organization_id, scan_id ON findings
FOR EACH ROW
EXECUTE FUNCTION check_finding_org_matches_scan();
"""


@pytest.fixture(scope="session")
def postgres_url() -> AsyncIterator[str]:
    """Throwaway Postgres for the session."""
    with PostgresContainer("postgres:16", driver=None) as pg:
        sync_url = pg.get_connection_url()
        async_url = sync_url.replace("postgresql+psycopg2://", "postgresql+asyncpg://", 1)
        async_url = async_url.replace("postgresql://", "postgresql+asyncpg://", 1)
        yield async_url


@pytest_asyncio.fixture(scope="session")
async def engine(postgres_url: str):
    """Async engine bound to the testcontainer."""
    eng = create_async_engine(postgres_url, future=True)
    async with eng.begin() as conn:
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pgcrypto;"))
        await conn.run_sync(Base.metadata.create_all)
        await conn.execute(text(_TRIGGER_FN_SQL))
        await conn.execute(text(_TRIGGER_SQL))
    yield eng
    await eng.dispose()


@pytest_asyncio.fixture
async def session(engine) -> AsyncIterator[AsyncSession]:
    """Per-test session; tables truncated after the test."""
    SessionLocal = async_sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)
    async with SessionLocal() as s:
        yield s
        await s.rollback()
    async with engine.begin() as conn:
        await conn.execute(text("TRUNCATE organizations RESTART IDENTITY CASCADE;"))


@pytest_asyncio.fixture
async def org(session: AsyncSession) -> Organization:
    """An organization for tests that need a tenant context."""
    repo = OrganizationRepository(session)
    o = await repo.create(name="Acme Health", slug="acme")
    await session.commit()
    return o
