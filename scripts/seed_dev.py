"""Idempotent dev-seed for the dashboard.

Creates (or fetches) a demo organization, a demo owner user, and a
target pointing at the bundled vulnerable Flask app, then enqueues
a fresh scan so the dashboard has something live to render.

Safe to re-run: the org/user/target are looked up by their natural
keys (slug, email, name-within-org) and only created when missing.
Each invocation always enqueues a new scan — that's the point of
re-running.

Usage:
    .venv/bin/python scripts/seed_dev.py
    make dev-seed
"""

from __future__ import annotations

import asyncio
from typing import Final

from fastapi_users.password import PasswordHelper
from sqlalchemy import select

from api.config import get_settings
from api.db import SessionLocal
from api.models.user import User
from api.repositories.organizations import OrganizationRepository
from api.repositories.scans import ScanRepository
from api.repositories.targets import TargetRepository
from worker.job import ScanJob
from worker.queue import ScanQueue

DEMO_ORG_SLUG: Final = "demo-health"
DEMO_ORG_NAME: Final = "Demo Health"
DEMO_USER_EMAIL: Final = "demo@example.com"
DEMO_USER_PASSWORD: Final = "demopassword123"
DEMO_TARGET_NAME: Final = "demo-vulnerable"
DEMO_TARGET_URL: Final = "http://localhost:8088"


async def _seed() -> None:
    """Run the idempotent seed flow against the live dev DB + Redis."""
    password_helper = PasswordHelper()

    async with SessionLocal() as session:
        org_repo = OrganizationRepository(session)
        organization = await org_repo.get_by_slug(DEMO_ORG_SLUG)
        if organization is None:
            organization = await org_repo.create(
                name=DEMO_ORG_NAME,
                slug=DEMO_ORG_SLUG,
                plan="free",
                is_active=True,
            )
            await session.commit()
            print(f"created organization {DEMO_ORG_SLUG} ({organization.id})")
        else:
            print(f"organization {DEMO_ORG_SLUG} already exists ({organization.id})")

        user = (
            await session.execute(select(User).where(User.email == DEMO_USER_EMAIL))
        ).scalar_one_or_none()
        if user is None:
            user = User(
                email=DEMO_USER_EMAIL,
                hashed_password=password_helper.hash(DEMO_USER_PASSWORD),
                is_active=True,
                is_verified=False,
                is_superuser=False,
                organization_id=organization.id,
                role="owner",
            )
            session.add(user)
            await session.commit()
            await session.refresh(user)
            print(f"created user {DEMO_USER_EMAIL} ({user.id})")
        else:
            print(f"user {DEMO_USER_EMAIL} already exists ({user.id})")

        target_repo = TargetRepository(session, organization.id)
        existing_targets = await target_repo.list(name=DEMO_TARGET_NAME)
        if existing_targets:
            target = existing_targets[0]
            print(f"target {DEMO_TARGET_NAME} already exists ({target.id})")
        else:
            target = await target_repo.create(
                name=DEMO_TARGET_NAME,
                base_url=DEMO_TARGET_URL,
                rate_limit_rps=0.0,
                created_by_user_id=user.id,
            )
            await session.commit()
            await session.refresh(target)
            print(f"created target {DEMO_TARGET_NAME} ({target.id})")

        # Always enqueue a fresh scan — re-running the seed is the way you
        # "trigger another demo run".
        scan_repo = ScanRepository(session, organization.id)
        scan = await scan_repo.create(
            target_id=target.id,
            status="queued",
            triggered_by="manual",
            triggered_by_user_id=user.id,
        )
        await session.commit()
        await session.refresh(scan)
        print(f"queued scan {scan.id}")

        scan_id = scan.id
        org_id = organization.id

    # Push to Redis after the DB commit (mirrors the API's order so a
    # worker that picks it up never races a not-yet-committed row).
    queue = ScanQueue.from_url(get_settings().redis_url)
    try:
        await queue.enqueue(ScanJob.new(scan_id=scan_id, organization_id=org_id))
        print(f"enqueued scan {scan_id} on redis")
    finally:
        await queue.close()


def main() -> None:
    """Console-script entry."""
    asyncio.run(_seed())


if __name__ == "__main__":
    main()
