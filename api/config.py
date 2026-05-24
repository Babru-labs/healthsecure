"""Application settings loaded from the environment.

Required env vars (``ENCRYPTION_KEY``, ``JWT_SECRET``) are validated at
startup. The process should fail fast if either is missing so that nothing
boots in a half-configured state.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, PostgresDsn
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Process-wide configuration."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    database_url: PostgresDsn = Field(
        default="postgresql+asyncpg://postgres:postgres@localhost:5432/healthsecure_dev",  # type: ignore[arg-type]
    )
    redis_url: str = "redis://localhost:6379/0"

    encryption_key: str = Field(..., min_length=1)
    jwt_secret: str = Field(..., min_length=1)
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60 * 24 * 7

    environment: Literal["dev", "staging", "prod"] = "dev"
    # Next.js dev defaults to :3000 but auto-bumps to the next free port
    # when 3000 is busy. Allowing both keeps local dev frictionless
    # without sacrificing the deny-by-default posture.
    cors_origins: list[str] = ["http://localhost:3000", "http://localhost:3001"]

    @property
    def sync_database_url(self) -> str:
        """Return the database URL with the sync psycopg2 driver.

        Alembic does not fully support async drivers for autogenerate, so
        migrations run against the sync URL while the application uses
        asyncpg.
        """
        url = str(self.database_url)
        return url.replace("postgresql+asyncpg://", "postgresql+psycopg2://", 1)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached process-wide ``Settings`` instance."""
    return Settings()  # type: ignore[call-arg]
