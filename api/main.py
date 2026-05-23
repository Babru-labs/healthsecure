"""FastAPI application entry point.

Routes are intentionally absent at this stage — this prompt builds the
schema and infrastructure. Routes are wired in a later prompt.
"""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.config import get_settings


def create_app() -> FastAPI:
    """Build and configure the FastAPI application."""
    settings = get_settings()
    app = FastAPI(
        title="HealthSecure Control Plane",
        version="0.1.0",
        docs_url="/docs" if settings.environment != "prod" else None,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/healthz", tags=["meta"])
    async def healthz() -> dict[str, str]:
        """Liveness probe used by orchestrators and uptime checks."""
        return {"status": "ok"}

    return app


app = create_app()


def run() -> None:
    """Console-script entry: run uvicorn against this app."""
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        "api.main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.environment == "dev",
    )
