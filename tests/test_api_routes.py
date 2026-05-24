"""End-to-end tests for the dashboard routes.

Each test signs up one (or two) orgs, then drives the routes via
``httpx.AsyncClient`` with the same ASGI app + DB session override
pattern as ``test_api_auth.py``. The critical class of tests here is
tenant isolation — org B must never be able to see or operate on org
A's resources.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.db import get_db
from api.main import create_app
from api.models.target import Target
from api.security import encryption


@pytest_asyncio.fixture
async def client(session: AsyncSession) -> AsyncIterator[AsyncClient]:
    """In-process HTTP client wired to the test DB session."""
    app = create_app()

    async def _override_get_db() -> AsyncIterator[AsyncSession]:
        yield session

    app.dependency_overrides[get_db] = _override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()


async def _signup(
    client: AsyncClient,
    *,
    email: str,
    slug: str,
    password: str = "ExamplePass1234",
    org_name: str | None = None,
) -> tuple[str, dict]:
    """Sign up; return (bearer-token, signup-response-json)."""
    resp = await client.post(
        "/signup",
        json={
            "email": email,
            "password": password,
            "organization_name": org_name or f"{slug.title()} Health",
            "organization_slug": slug,
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return body["access_token"], body


def _auth(token: str) -> dict[str, str]:
    """Build the Authorization header for a bearer token."""
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# Target CRUD
# ---------------------------------------------------------------------------

async def test_create_target_encrypts_auth_token(
    client: AsyncClient, session: AsyncSession
) -> None:
    """auth_token is stored encrypted; only the boolean flag is returned."""
    token, _ = await _signup(client, email="a@example.com", slug="org-a")
    plaintext = "super-secret-bearer"
    resp = await client.post(
        "/targets",
        headers=_auth(token),
        json={"name": "demo", "base_url": "http://localhost:8080", "auth_token": plaintext},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["auth_token_set"] is True
    assert "auth_token" not in body
    assert "auth_token_encrypted" not in body

    db_target = (
        await session.execute(select(Target).where(Target.name == "demo"))
    ).scalar_one()
    assert isinstance(db_target.auth_token_encrypted, bytes)
    assert db_target.auth_token_encrypted != plaintext.encode("utf-8")
    assert encryption.decrypt(db_target.auth_token_encrypted) == plaintext


async def test_get_target_never_returns_decrypted_token(client: AsyncClient) -> None:
    """No code path leaks the plaintext token in any response payload."""
    token, _ = await _signup(client, email="a@example.com", slug="org-a")
    plaintext = "super-secret-bearer"
    create = await client.post(
        "/targets",
        headers=_auth(token),
        json={"name": "demo", "base_url": "http://localhost:8080", "auth_token": plaintext},
    )
    target_id = create.json()["id"]

    one = await client.get(f"/targets/{target_id}", headers=_auth(token))
    listed = await client.get("/targets", headers=_auth(token))
    for payload in (one.text, listed.text):
        assert plaintext not in payload


async def test_list_targets_only_returns_current_org_targets(client: AsyncClient) -> None:
    """Tenant isolation: org B cannot list org A's targets."""
    token_a, _ = await _signup(client, email="a@example.com", slug="org-a")
    token_b, _ = await _signup(client, email="b@example.com", slug="org-b")

    await client.post(
        "/targets",
        headers=_auth(token_a),
        json={"name": "a-target", "base_url": "http://a.example.com"},
    )
    listed_b = await client.get("/targets", headers=_auth(token_b))
    assert listed_b.status_code == 200
    assert listed_b.json() == []

    listed_a = await client.get("/targets", headers=_auth(token_a))
    names_a = {t["name"] for t in listed_a.json()}
    assert names_a == {"a-target"}


async def test_update_target_preserves_token_when_not_provided(
    client: AsyncClient, session: AsyncSession
) -> None:
    """PATCH without auth_token leaves the encrypted token untouched."""
    token, _ = await _signup(client, email="a@example.com", slug="org-a")
    plaintext = "first-secret"
    create = await client.post(
        "/targets",
        headers=_auth(token),
        json={"name": "demo", "base_url": "http://localhost:8080", "auth_token": plaintext},
    )
    target_id = create.json()["id"]

    patch = await client.patch(
        f"/targets/{target_id}",
        headers=_auth(token),
        json={"name": "renamed"},
    )
    assert patch.status_code == 200
    body = patch.json()
    assert body["name"] == "renamed"
    assert body["auth_token_set"] is True

    db_target = (
        await session.execute(select(Target).where(Target.name == "renamed"))
    ).scalar_one()
    assert encryption.decrypt(db_target.auth_token_encrypted) == plaintext


async def test_delete_target_removes_it(client: AsyncClient) -> None:
    """DELETE returns 204 and the target subsequently 404s."""
    token, _ = await _signup(client, email="a@example.com", slug="org-a")
    create = await client.post(
        "/targets",
        headers=_auth(token),
        json={"name": "demo", "base_url": "http://localhost:8080"},
    )
    target_id = create.json()["id"]
    deleted = await client.delete(f"/targets/{target_id}", headers=_auth(token))
    assert deleted.status_code == 204
    missing = await client.get(f"/targets/{target_id}", headers=_auth(token))
    assert missing.status_code == 404


async def test_create_target_duplicate_name_returns_409(
    client: AsyncClient,
) -> None:
    """Two targets in one org with the same name → 409 target_name_taken."""
    token, _ = await _signup(client, email="a@example.com", slug="org-a")
    first = await client.post(
        "/targets",
        headers=_auth(token),
        json={"name": "demo", "base_url": "http://localhost:8080"},
    )
    assert first.status_code == 201, first.text

    dup = await client.post(
        "/targets",
        headers=_auth(token),
        json={"name": "demo", "base_url": "http://localhost:9090"},
    )
    assert dup.status_code == 409, dup.text
    assert dup.json()["detail"] == "target_name_taken"


async def test_create_target_same_name_in_different_orgs_succeeds(
    client: AsyncClient,
) -> None:
    """The uniqueness constraint is per-org; cross-org reuse is allowed."""
    token_a, _ = await _signup(client, email="a@example.com", slug="org-a")
    token_b, _ = await _signup(client, email="b@example.com", slug="org-b")

    a = await client.post(
        "/targets",
        headers=_auth(token_a),
        json={"name": "demo", "base_url": "http://localhost:8080"},
    )
    b = await client.post(
        "/targets",
        headers=_auth(token_b),
        json={"name": "demo", "base_url": "http://localhost:9090"},
    )
    assert a.status_code == 201, a.text
    assert b.status_code == 201, b.text


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------

async def test_create_scan_for_own_target_succeeds(client: AsyncClient) -> None:
    """POST /scans with a tenant-owned target → 201 queued."""
    token, _ = await _signup(client, email="a@example.com", slug="org-a")
    target = await client.post(
        "/targets",
        headers=_auth(token),
        json={"name": "demo", "base_url": "http://localhost:8080"},
    )
    scan = await client.post(
        "/scans",
        headers=_auth(token),
        json={"target_id": target.json()["id"]},
    )
    assert scan.status_code == 201, scan.text
    body = scan.json()
    assert body["status"] == "queued"
    assert body["triggered_by"] == "manual"


async def test_create_scan_for_other_orgs_target_404s(client: AsyncClient) -> None:
    """A user from org B trying to scan org A's target gets 404 (not 403)."""
    token_a, _ = await _signup(client, email="a@example.com", slug="org-a")
    token_b, _ = await _signup(client, email="b@example.com", slug="org-b")

    target = await client.post(
        "/targets",
        headers=_auth(token_a),
        json={"name": "a-target", "base_url": "http://a.example.com"},
    )
    cross = await client.post(
        "/scans",
        headers=_auth(token_b),
        json={"target_id": target.json()["id"]},
    )
    assert cross.status_code == 404


async def test_cancel_queued_scan_updates_status(client: AsyncClient) -> None:
    """Cancelling a queued scan flips status to 'cancelled'."""
    token, _ = await _signup(client, email="a@example.com", slug="org-a")
    target = await client.post(
        "/targets",
        headers=_auth(token),
        json={"name": "demo", "base_url": "http://localhost:8080"},
    )
    scan = await client.post(
        "/scans",
        headers=_auth(token),
        json={"target_id": target.json()["id"]},
    )
    scan_id = scan.json()["id"]

    cancelled = await client.post(f"/scans/{scan_id}/cancel", headers=_auth(token))
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"


async def test_cancel_running_scan_is_noop(
    client: AsyncClient, session: AsyncSession
) -> None:
    """Cancelling a running scan leaves status unchanged."""
    from api.models.scan import Scan

    token, _ = await _signup(client, email="a@example.com", slug="org-a")
    target = await client.post(
        "/targets",
        headers=_auth(token),
        json={"name": "demo", "base_url": "http://localhost:8080"},
    )
    scan = await client.post(
        "/scans",
        headers=_auth(token),
        json={"target_id": target.json()["id"]},
    )
    scan_id = scan.json()["id"]

    # Flip directly to 'running' in the DB to simulate worker pickup.
    db_scan = (
        await session.execute(select(Scan).where(Scan.id == scan_id))
    ).scalar_one()
    db_scan.status = "running"
    await session.commit()

    resp = await client.post(f"/scans/{scan_id}/cancel", headers=_auth(token))
    assert resp.status_code == 200
    assert resp.json()["status"] == "running"


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

async def test_update_finding_status_records_user_and_timestamp(
    client: AsyncClient, session: AsyncSession
) -> None:
    """PATCH /findings/{id}/status stamps the user + timestamp."""
    from api.models.finding import Finding
    from api.models.scan import Scan

    token, sign = await _signup(client, email="a@example.com", slug="org-a")
    user_id = sign["user"]["id"]
    target = await client.post(
        "/targets",
        headers=_auth(token),
        json={"name": "demo", "base_url": "http://localhost:8080"},
    )
    scan = await client.post(
        "/scans",
        headers=_auth(token),
        json={"target_id": target.json()["id"]},
    )

    # Hand-insert a finding (the worker would normally do this).
    db_scan = (
        await session.execute(select(Scan).where(Scan.id == scan.json()["id"]))
    ).scalar_one()
    finding = Finding(
        organization_id=db_scan.organization_id,
        scan_id=db_scan.id,
        module="phi_leakage",
        category="phi_leakage",
        severity="high",
        title="SSN exposed",
        description="...",
        location="GET /users/1",
        fingerprint="f" * 64,
    )
    session.add(finding)
    await session.commit()
    await session.refresh(finding)

    patch = await client.patch(
        f"/findings/{finding.id}/status",
        headers=_auth(token),
        json={"status": "acknowledged"},
    )
    assert patch.status_code == 200, patch.text
    body = patch.json()
    assert body["status"] == "acknowledged"
    assert body["acknowledged_by_user_id"] == user_id
    assert body["acknowledged_at"] is not None


async def test_list_findings_filtered_by_severity(
    client: AsyncClient, session: AsyncSession
) -> None:
    """?severity=high returns only the high finding."""
    from api.models.finding import Finding
    from api.models.scan import Scan

    token, _ = await _signup(client, email="a@example.com", slug="org-a")
    target = await client.post(
        "/targets",
        headers=_auth(token),
        json={"name": "demo", "base_url": "http://localhost:8080"},
    )
    scan = await client.post(
        "/scans",
        headers=_auth(token),
        json={"target_id": target.json()["id"]},
    )
    db_scan = (
        await session.execute(select(Scan).where(Scan.id == scan.json()["id"]))
    ).scalar_one()
    for sev, fp in (("high", "h"), ("low", "l")):
        session.add(
            Finding(
                organization_id=db_scan.organization_id,
                scan_id=db_scan.id,
                module="phi_leakage",
                category="phi_leakage",
                severity=sev,
                title=f"{sev} finding",
                description="...",
                location="/",
                fingerprint=fp * 64,
            )
        )
    await session.commit()

    high_only = await client.get("/findings?severity=high", headers=_auth(token))
    assert high_only.status_code == 200
    body = high_only.json()
    assert len(body) == 1
    assert body[0]["severity"] == "high"


# ---------------------------------------------------------------------------
# Role enforcement
# ---------------------------------------------------------------------------

async def _make_viewer(session: AsyncSession, client: AsyncClient) -> tuple[str, str]:
    """Sign up an org's owner, demote a second user to viewer; return tokens."""
    owner_token, _ = await _signup(client, email="o@example.com", slug="viewer-org")
    # Sign up a second org just to lazily create a second user is messy.
    # Easier: create a viewer directly in the DB, then log them in.
    from fastapi_users.password import PasswordHelper

    from api.models.user import User

    ph = PasswordHelper()
    # Resolve the org id from the owner's /me.
    me = await client.get("/me", headers=_auth(owner_token))
    org_id = me.json()["organization"]["id"]

    viewer = User(
        email="v@example.com",
        hashed_password=ph.hash("ExamplePass1234"),
        is_active=True,
        is_verified=False,
        is_superuser=False,
        organization_id=org_id,
        role="viewer",
    )
    session.add(viewer)
    await session.commit()

    login = await client.post(
        "/auth/jwt/login",
        data={"username": "v@example.com", "password": "ExamplePass1234"},
    )
    assert login.status_code == 200
    return owner_token, login.json()["access_token"]


async def test_viewer_cannot_create_target(
    client: AsyncClient, session: AsyncSession
) -> None:
    """A viewer hitting POST /targets gets 403."""
    _, viewer_token = await _make_viewer(session, client)
    resp = await client.post(
        "/targets",
        headers=_auth(viewer_token),
        json={"name": "denied", "base_url": "http://localhost:8080"},
    )
    assert resp.status_code == 403


async def test_viewer_can_read_target(
    client: AsyncClient, session: AsyncSession
) -> None:
    """A viewer hitting GET /targets gets 200."""
    owner_token, viewer_token = await _make_viewer(session, client)
    await client.post(
        "/targets",
        headers=_auth(owner_token),
        json={"name": "shared", "base_url": "http://localhost:8080"},
    )
    resp = await client.get("/targets", headers=_auth(viewer_token))
    assert resp.status_code == 200
    assert len(resp.json()) == 1


async def test_only_owner_can_update_org_name(
    client: AsyncClient, session: AsyncSession
) -> None:
    """An admin PATCH-ing the org gets 403; the owner gets 200."""
    from fastapi_users.password import PasswordHelper

    from api.models.user import User

    owner_token, _ = await _signup(client, email="o2@example.com", slug="org-only-owner")
    me = await client.get("/me", headers=_auth(owner_token))
    org_id = me.json()["organization"]["id"]

    ph = PasswordHelper()
    admin = User(
        email="admin@example.com",
        hashed_password=ph.hash("ExamplePass1234"),
        is_active=True,
        is_verified=False,
        is_superuser=False,
        organization_id=org_id,
        role="admin",
    )
    session.add(admin)
    await session.commit()
    admin_login = await client.post(
        "/auth/jwt/login",
        data={"username": "admin@example.com", "password": "ExamplePass1234"},
    )
    admin_token = admin_login.json()["access_token"]

    denied = await client.patch(
        "/organizations/current",
        headers=_auth(admin_token),
        json={"name": "Renamed Health"},
    )
    assert denied.status_code == 403

    allowed = await client.patch(
        "/organizations/current",
        headers=_auth(owner_token),
        json={"name": "Renamed Health"},
    )
    assert allowed.status_code == 200
    assert allowed.json()["name"] == "Renamed Health"


# Keep pytest from emitting "unused import" warnings on local helpers.
_ = pytest
