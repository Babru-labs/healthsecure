"""FastAPI application entry point.

Wires up:
  * CORS + GZip middleware
  * Request-logging middleware (method, path, status, duration, user_id)
  * Routers: signup, auth (FastAPI-Users), orgs, targets, scans, findings
  * Exception handlers: ValueError → 400, NotFoundError → 404, all else → 500
  * /healthz liveness probe
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from api.auth.routes import router as auth_router
from api.config import get_settings
from api.errors import AuthorizationError, NotFoundError
from api.routes.findings import router as findings_router
from api.routes.organizations import router as organizations_router
from api.routes.scans import router as scans_router
from api.routes.signup import router as signup_router
from api.routes.targets import router as targets_router
from scanner.utils.logging import get_logger

log = get_logger("api.request")

VERSION = "0.1.0"


class RequestLogMiddleware(BaseHTTPMiddleware):
    """Log one INFO line per request after the response is generated."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable],
    ):
        """Time the request, then log method/path/status/duration/user."""
        start = time.perf_counter()
        response = await call_next(request)
        duration_ms = (time.perf_counter() - start) * 1000.0

        # ``current_active_user`` runs as a dependency inside the route,
        # not as middleware, so we don't have the user object here. We
        # surface it best-effort via ``request.state.user_id`` if the
        # route bothered to set it; otherwise the field is left blank.
        user_id: uuid.UUID | None = getattr(request.state, "user_id", None)
        log.info(
            "%s %s -> %d in %.1fms user=%s",
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
            user_id or "-",
        )
        return response


def _sanitize_error(message: str) -> str:
    """Trim internal-error messages to a short, safe public string."""
    cleaned = (message or "internal_error").splitlines()[0].strip()
    return cleaned[:200] if cleaned else "internal_error"


def create_app() -> FastAPI:
    """Build and configure the FastAPI application."""
    settings = get_settings()
    app = FastAPI(
        title="HealthSecure API",
        version=VERSION,
        docs_url="/docs" if settings.environment != "prod" else None,
        openapi_url="/openapi.json" if settings.environment != "prod" else None,
    )

    # CORS: the dashboard authenticates with bearer tokens in the
    # Authorization header (see web/src/lib/auth/store.ts). We do NOT
    # send cookies, so allow_credentials stays False — which keeps the
    # browser's CORS preflight permissive and lets us avoid the CSRF
    # plumbing a cookie-based session would force on us.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(GZipMiddleware, minimum_size=1024)
    app.add_middleware(RequestLogMiddleware)

    # --- Routes -----------------------------------------------------------
    app.include_router(signup_router)
    app.include_router(auth_router)
    app.include_router(organizations_router)
    app.include_router(targets_router)
    app.include_router(scans_router)
    app.include_router(findings_router)

    # --- Health check -----------------------------------------------------
    @app.get("/healthz", tags=["meta"])
    async def healthz() -> dict[str, str]:
        """Liveness probe used by orchestrators and uptime checks."""
        return {"status": "ok", "version": VERSION}

    # --- Exception handlers ----------------------------------------------
    @app.exception_handler(NotFoundError)
    async def _not_found(_: Request, exc: NotFoundError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": exc.message})

    @app.exception_handler(AuthorizationError)
    async def _forbidden(_: Request, exc: AuthorizationError) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": exc.message})

    @app.exception_handler(ValueError)
    async def _bad_request(_: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": _sanitize_error(str(exc))})

    @app.exception_handler(Exception)
    async def _internal(_: Request, exc: Exception) -> JSONResponse:
        # Log the full exception, but never leak the stack to the client.
        log.exception("unhandled exception in request: %r", exc)
        return JSONResponse(status_code=500, content={"detail": "internal_error"})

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


if __name__ == "__main__":
    run()
