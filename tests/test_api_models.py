"""Tests for the control-plane schema, repositories, and encryption.

Uses ``testcontainers-postgres`` to spin up a throwaway Postgres container
per test session. Schema is created with ``Base.metadata.create_all`` so
tests do not depend on running migrations (migrations are tested
separately via ``alembic upgrade head`` against the dev DB).
"""

from __future__ import annotations

import os
import uuid
from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from cryptography.fernet import Fernet
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from testcontainers.postgres import PostgresContainer

# Provide required settings before any `api.*` import that triggers Settings().
os.environ.setdefault("ENCRYPTION_KEY", Fernet.generate_key().decode("utf-8"))
os.environ.setdefault("JWT_SECRET", "test-jwt-secret-not-used-in-prod")
os.environ.setdefault(
    "DATABASE_URL",
    "postgresql+asyncpg://postgres:postgres@localhost:5432/healthsecure_dev",
)

from api.models import Base, Organization, Target  # noqa: E402
from api.models.api_key import ApiKey  # noqa: E402
from api.models.finding import Finding  # noqa: E402
from api.models.scan import Scan  # noqa: E402
from api.models.user import User  # noqa: E402
from api.repositories.organizations import OrganizationRepository  # noqa: E402
from api.repositories.targets import TargetRepository  # noqa: E402
from api.security import encryption  # noqa: E402


@pytest.fixture(scope="session")
def postgres_url() -> AsyncIterator[str]:
    """Start a throwaway Postgres container for the test session."""
    with PostgresContainer("postgres:16", driver=None) as pg:
        sync_url = pg.get_connection_url()
        # testcontainers returns 'postgresql+psycopg2://...' by default.
        # We need the asyncpg URL for SQLAlchemy async.
        async_url = sync_url.replace("postgresql+psycopg2://", "postgresql+asyncpg://", 1)
        async_url = async_url.replace("postgresql://", "postgresql+asyncpg://", 1)
        yield async_url


# Mirror of migration debb64caef2a. Kept as two separate statements because
# asyncpg refuses to run multiple commands in one prepared exec.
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


@pytest_asyncio.fixture(scope="session")
async def engine(postgres_url: str):
    """Async engine bound to the testcontainer Postgres."""
    eng = create_async_engine(postgres_url, future=True)
    async with eng.begin() as conn:
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pgcrypto;"))
        await conn.run_sync(Base.metadata.create_all)
        # Mirror the trigger migration so the test DB matches production.
        await conn.execute(text(_TRIGGER_FN_SQL))
        await conn.execute(text(_TRIGGER_SQL))
    yield eng
    await eng.dispose()


@pytest_asyncio.fixture
async def session(engine) -> AsyncIterator[AsyncSession]:
    """A clean session whose changes are rolled back at the end of each test."""
    SessionLocal = async_sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)
    async with SessionLocal() as s:
        yield s
        await s.rollback()
    # Clean tables between tests (cascades clean everything else).
    async with engine.begin() as conn:
        await conn.execute(text("TRUNCATE organizations RESTART IDENTITY CASCADE;"))


@pytest_asyncio.fixture
async def org(session: AsyncSession) -> Organization:
    """An organization for tests that need a tenant context."""
    repo = OrganizationRepository(session)
    o = await repo.create(name="Acme Health", slug="acme")
    await session.commit()
    return o


# ---------------------------------------------------------------------------
# Model round-trip tests
# ---------------------------------------------------------------------------

async def test_organization_roundtrip(session: AsyncSession) -> None:
    """Organization can be created and read back."""
    repo = OrganizationRepository(session)
    org = await repo.create(name="MedCo", slug="medco")
    await session.commit()
    fetched = await repo.get_by_slug("medco")
    assert fetched is not None
    assert fetched.id == org.id
    assert fetched.name == "MedCo"
    assert fetched.plan == "free"
    assert fetched.is_active is True
    assert fetched.created_at is not None
    assert fetched.updated_at is not None


async def test_user_roundtrip(session: AsyncSession, org: Organization) -> None:
    """User can be created and is linked to its organization."""
    user = User(
        email="alice@example.com",
        hashed_password="$2b$12$fakebcrypt",
        organization_id=org.id,
    )
    session.add(user)
    await session.commit()
    await session.refresh(user)
    assert user.id is not None
    assert user.role == "member"
    assert user.is_active is True


async def test_target_with_encrypted_token_roundtrip(
    session: AsyncSession, org: Organization
) -> None:
    """Target stores an encrypted auth token and survives a round-trip."""
    secret = "super-secret-bearer-token"
    ciphertext = encryption.encrypt(secret)
    repo = TargetRepository(session, organization_id=org.id)
    target = await repo.create(
        name="API",
        base_url="https://api.example.com",
        auth_token_encrypted=ciphertext,
        auth_token_set=True,
    )
    await session.commit()

    fetched = await repo.get(target.id)
    assert fetched is not None
    assert fetched.auth_token_encrypted is not None
    assert encryption.decrypt(fetched.auth_token_encrypted) == secret
    assert fetched.auth_token_set is True
    assert fetched.scope == []
    assert fetched.enabled_modules == []
    assert fetched.rate_limit_rps == 5.0


async def test_scan_and_finding_roundtrip(session: AsyncSession, org: Organization) -> None:
    """Scan + Finding can be created with denormalized organization_id."""
    target = Target(organization_id=org.id, name="t1", base_url="https://x")
    session.add(target)
    await session.flush()

    scan = Scan(organization_id=org.id, target_id=target.id, status="running")
    session.add(scan)
    await session.flush()

    finding = Finding(
        organization_id=org.id,
        scan_id=scan.id,
        module="phi_leakage",
        category="phi_leakage",
        severity="high",
        title="SSN exposed",
        description="Endpoint returns SSN in plaintext",
        location="GET /users/1",
        fingerprint="a" * 64,
    )
    session.add(finding)
    await session.commit()
    await session.refresh(finding)

    assert finding.organization_id == org.id
    assert finding.status == "open"
    assert finding.references == []
    assert finding.compliance == {}


async def test_api_key_roundtrip(session: AsyncSession, org: Organization) -> None:
    """ApiKey persists scopes as JSONB."""
    key = ApiKey(
        organization_id=org.id,
        name="ci-bot",
        key_prefix="hs_live_abc",
        key_hash="$2b$12$fakehash",
        scopes=["scans:create", "scans:read"],
    )
    session.add(key)
    await session.commit()
    await session.refresh(key)
    assert key.scopes == ["scans:create", "scans:read"]


# ---------------------------------------------------------------------------
# Tenant isolation
# ---------------------------------------------------------------------------

async def test_tenant_isolation_blocks_cross_org_get(session: AsyncSession) -> None:
    """A TargetRepository bound to org A cannot read org B's target via get()."""
    orgs = OrganizationRepository(session)
    org_a = await orgs.create(name="A", slug="org-a")
    org_b = await orgs.create(name="B", slug="org-b")
    await session.commit()

    repo_b = TargetRepository(session, organization_id=org_b.id)
    target_b = await repo_b.create(name="b-target", base_url="https://b.example.com")
    await session.commit()

    repo_a = TargetRepository(session, organization_id=org_a.id)
    leaked = await repo_a.get(target_b.id)
    assert leaked is None


async def test_tenant_isolation_blocks_cross_org_list(session: AsyncSession) -> None:
    """list() for org A returns only org A's targets."""
    orgs = OrganizationRepository(session)
    org_a = await orgs.create(name="A", slug="org-a")
    org_b = await orgs.create(name="B", slug="org-b")
    await session.commit()

    repo_a = TargetRepository(session, organization_id=org_a.id)
    repo_b = TargetRepository(session, organization_id=org_b.id)
    await repo_a.create(name="a1", base_url="https://a1.example.com")
    await repo_a.create(name="a2", base_url="https://a2.example.com")
    await repo_b.create(name="b1", base_url="https://b1.example.com")
    await session.commit()

    a_targets = await repo_a.list()
    b_targets = await repo_b.list()
    assert {t.name for t in a_targets} == {"a1", "a2"}
    assert {t.name for t in b_targets} == {"b1"}


async def test_repository_create_overrides_organization_id(
    session: AsyncSession,
) -> None:
    """Passing organization_id to create() does NOT escape the tenant binding."""
    orgs = OrganizationRepository(session)
    org_a = await orgs.create(name="A", slug="org-a")
    org_b = await orgs.create(name="B", slug="org-b")
    await session.commit()

    repo_a = TargetRepository(session, organization_id=org_a.id)
    target = await repo_a.create(
        name="t",
        base_url="https://example.com",
        organization_id=org_b.id,  # attempt to escape
    )
    await session.commit()
    assert target.organization_id == org_a.id


def test_repository_requires_uuid_organization_id() -> None:
    """Constructing a repo with a non-UUID organization_id is a programmer error."""
    with pytest.raises(TypeError):
        TargetRepository(session=None, organization_id="not-a-uuid")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Encryption
# ---------------------------------------------------------------------------

def test_encryption_roundtrip() -> None:
    """encrypt(s) -> decrypt(...) yields the original string."""
    secret = "Bearer eyJraWQiOiJsZWFzdC1wcml2aWxlZ2UifQ.payload.sig"
    ciphertext = encryption.encrypt(secret)
    assert isinstance(ciphertext, bytes)
    assert ciphertext != secret.encode("utf-8")
    assert encryption.decrypt(ciphertext) == secret


def test_encryption_decrypt_rejects_garbage() -> None:
    """Malformed ciphertext raises DecryptionError."""
    with pytest.raises(encryption.DecryptionError):
        encryption.decrypt(b"not-a-fernet-token")


def test_encryption_fails_clearly_with_bad_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """A non-Fernet ENCRYPTION_KEY produces a clear InvalidEncryptionKey."""
    encryption._fernet.cache_clear()
    from api.config import get_settings

    get_settings.cache_clear()
    monkeypatch.setenv("ENCRYPTION_KEY", "obviously-not-base64-fernet-key")
    try:
        with pytest.raises(encryption.InvalidEncryptionKey):
            encryption.encrypt("anything")
    finally:
        encryption._fernet.cache_clear()
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# Unique constraints
# ---------------------------------------------------------------------------

async def test_target_name_unique_within_org(session: AsyncSession, org: Organization) -> None:
    """Two targets in the same org cannot share a name."""
    from sqlalchemy.exc import IntegrityError

    repo = TargetRepository(session, organization_id=org.id)
    await repo.create(name="dup", base_url="https://a.example.com")
    await session.commit()
    with pytest.raises(IntegrityError):
        await repo.create(name="dup", base_url="https://b.example.com")
        await session.commit()
    await session.rollback()


async def test_finding_org_id_mismatch_rejected_by_db(session: AsyncSession) -> None:
    """The DB trigger blocks a Finding whose organization_id != scan's.

    The repository layer also enforces this, but the trigger is defense
    in depth: if anyone inserts via raw session.add bypassing the repo,
    the database itself must refuse the row.
    """
    from sqlalchemy.exc import DBAPIError

    orgs = OrganizationRepository(session)
    org_a = await orgs.create(name="A", slug="org-a")
    org_b = await orgs.create(name="B", slug="org-b")
    await session.commit()

    target_a = Target(organization_id=org_a.id, name="t", base_url="https://a.example.com")
    session.add(target_a)
    await session.flush()
    scan_a = Scan(organization_id=org_a.id, target_id=target_a.id, status="running")
    session.add(scan_a)
    await session.flush()
    await session.commit()

    rogue = Finding(
        organization_id=org_b.id,  # mismatched on purpose
        scan_id=scan_a.id,
        module="phi_leakage",
        category="phi_leakage",
        severity="high",
        title="Should never persist",
        description="Crosses tenants — the trigger must reject this.",
        location="GET /x",
        fingerprint="b" * 64,
    )
    session.add(rogue)
    with pytest.raises(DBAPIError) as exc_info:
        await session.flush()
    assert "does not match" in str(exc_info.value)
    await session.rollback()


async def test_target_name_can_repeat_across_orgs(session: AsyncSession) -> None:
    """The same target name is allowed in two different orgs."""
    orgs = OrganizationRepository(session)
    org_a = await orgs.create(name="A", slug="org-a")
    org_b = await orgs.create(name="B", slug="org-b")
    await session.commit()

    await TargetRepository(session, organization_id=org_a.id).create(
        name="shared", base_url="https://a.example.com"
    )
    await TargetRepository(session, organization_id=org_b.id).create(
        name="shared", base_url="https://b.example.com"
    )
    await session.commit()
    # If we get here without IntegrityError, the constraint is correctly per-org.
    assert uuid.UUID(str(org_a.id)) != uuid.UUID(str(org_b.id))
