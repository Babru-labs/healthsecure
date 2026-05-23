"""Auth wiring: FastAPI-Users manager, JWT backend, schemas, deps, routes."""

from api.auth.backend import auth_backend, get_jwt_strategy
from api.auth.deps import (
    current_active_user,
    current_optional_user,
    current_superuser,
    fastapi_users,
)
from api.auth.manager import UserManager, get_user_manager
from api.auth.schemas import UserCreate, UserRead, UserUpdate

__all__ = [
    "UserCreate",
    "UserManager",
    "UserRead",
    "UserUpdate",
    "auth_backend",
    "current_active_user",
    "current_optional_user",
    "current_superuser",
    "fastapi_users",
    "get_jwt_strategy",
    "get_user_manager",
]
