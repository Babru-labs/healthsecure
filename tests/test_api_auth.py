"""Auth/signup tests for the FastAPI app.

Uses ``httpx.AsyncClient`` against an ``ASGITransport`` so the in-process
app shares the same session/transaction as the test fixtures. The
``api.db.get_db`` dependency is overridden so route handlers commit
through the same DB engine as the test setup.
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
from api.models.user import User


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


def _signup_payload(
    *,
    email: str = "alice@example.com",
    password: str = "ExamplePass1234",
    organization_name: str = "Example Health",
    organization_slug: str = "example-health",
) -> dict[str, str]:
    """Build a valid signup body."""
    return {
        "email": email,
        "password": password,
        "organization_name": organization_name,
        "organization_slug": organization_slug,
    }


# ---------------------------------------------------------------------------
# Signup flow
# ---------------------------------------------------------------------------

async def test_signup_creates_user_and_org_and_returns_token(
    client: AsyncClient, session: AsyncSession
) -> None:
    """A valid signup creates the org + owner user and returns a JWT."""
    resp = await client.post("/signup", json=_signup_payload())
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["organization"]["slug"] == "example-health"
    assert body["organization"]["plan"] == "free"
    assert body["user"]["email"] == "alice@example.com"
    assert body["user"]["role"] == "owner"
    assert body["user"]["organization_id"] == body["organization"]["id"]
    assert body["token_type"] == "bearer"
    assert isinstance(body["access_token"], str) and body["access_token"].count(".") == 2

    # And the user is actually in the DB.
    user = (
        await session.execute(select(User).where(User.email == "alice@example.com"))
    ).scalar_one()
    assert user.role == "owner"


async def test_signup_rejects_duplicate_slug(client: AsyncClient) -> None:
    """Two signups with the same slug → 409."""
    first = await client.post("/signup", json=_signup_payload(email="a@example.com"))
    assert first.status_code == 201
    second = await client.post(
        "/signup",
        json=_signup_payload(email="b@example.com"),
    )
    assert second.status_code == 409
    assert second.json()["detail"] == "organization_slug_taken"


async def test_signup_rejects_duplicate_email(client: AsyncClient) -> None:
    """Two signups with the same email → 409."""
    first = await client.post("/signup", json=_signup_payload())
    assert first.status_code == 201
    second = await client.post(
        "/signup",
        json=_signup_payload(organization_slug="other-health"),
    )
    assert second.status_code == 409
    assert second.json()["detail"] == "email_taken"


@pytest.mark.parametrize(
    "password,reason",
    [
        ("short1", "at least 12"),  # too short
        ("abcdefghijklmn", "letter and one digit"),  # no digit
        ("alice@exampleX9999", "local-part"),  # contains email local-part
    ],
)
async def test_signup_rejects_weak_password(
    client: AsyncClient, password: str, reason: str
) -> None:
    """Weak passwords fail validation with 422 and a useful reason."""
    payload = _signup_payload(password=password)
    resp = await client.post("/signup", json=payload)
    assert resp.status_code == 422, resp.text
    assert reason in resp.json()["detail"]


async def test_signup_rejects_bad_slug_format(client: AsyncClient) -> None:
    """Slugs with uppercase / leading hyphen are rejected (422)."""
    bad = await client.post(
        "/signup", json=_signup_payload(organization_slug="-bad-Slug")
    )
    assert bad.status_code == 422
    assert bad.json()["detail"] == "organization_slug_invalid"


# ---------------------------------------------------------------------------
# Login + protection
# ---------------------------------------------------------------------------

async def test_login_returns_jwt(client: AsyncClient) -> None:
    """After signup, /auth/jwt/login returns a JWT for the same user."""
    await client.post("/signup", json=_signup_payload())
    resp = await client.post(
        "/auth/jwt/login",
        data={"username": "alice@example.com", "password": "ExamplePass1234"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["token_type"] == "bearer"
    assert isinstance(body["access_token"], str) and body["access_token"].count(".") == 2


async def test_login_updates_last_login_at(
    client: AsyncClient, session: AsyncSession
) -> None:
    """Logging in stamps ``users.last_login_at``."""
    await client.post("/signup", json=_signup_payload())
    user = (
        await session.execute(select(User).where(User.email == "alice@example.com"))
    ).scalar_one()
    assert user.last_login_at is None

    resp = await client.post(
        "/auth/jwt/login",
        data={"username": "alice@example.com", "password": "ExamplePass1234"},
    )
    assert resp.status_code == 200
    # Refresh from the DB — the manager wrote in the request's session.
    await session.refresh(user)
    assert user.last_login_at is not None


async def test_protected_route_requires_auth(client: AsyncClient) -> None:
    """Hitting a protected route without a bearer → 401."""
    resp = await client.get("/targets")
    assert resp.status_code == 401
