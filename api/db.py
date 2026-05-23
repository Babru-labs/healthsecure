"""Async SQLAlchemy engine, session factory, and FastAPI dependency."""

from __future__ import annotations

from collections.abc import AsyncGenerator

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from api.config import get_settings


def _build_engine() -> "create_async_engine":  # type: ignore[valid-type]
    """Create the async engine from settings."""
    settings = get_settings()
    return create_async_engine(
        str(settings.database_url),
        pool_pre_ping=True,
        future=True,
    )


engine = _build_engine()

SessionLocal: async_sessionmaker[AsyncSession] = async_sessionmaker(
    bind=engine,
    expire_on_commit=False,
    autoflush=False,
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency: yield a transactional async session.

    The session is closed after the request and any uncommitted state is
    rolled back implicitly when the context manager exits.
    """
    async with SessionLocal() as session:
        yield session
