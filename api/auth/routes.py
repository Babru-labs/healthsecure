"""Mount FastAPI-Users' built-in routers under ``/auth`` and ``/users``.

Excluded on purpose: ``get_register_router`` — the project's signup
flow lives at :mod:`api.routes.signup` because it also creates an
organization in the same transaction.
"""

from __future__ import annotations

from fastapi import APIRouter

from api.auth.backend import auth_backend
from api.auth.deps import fastapi_users
from api.auth.schemas import UserRead, UserUpdate

router = APIRouter()

router.include_router(
    fastapi_users.get_auth_router(auth_backend),
    prefix="/auth/jwt",
    tags=["auth"],
)
router.include_router(
    fastapi_users.get_users_router(UserRead, UserUpdate),
    prefix="/users",
    tags=["users"],
)
