"""Shared dependencies exposing FastAPI-Users' ``current_user`` helpers."""

from __future__ import annotations

import uuid

from fastapi_users import FastAPIUsers

from api.auth.backend import auth_backend
from api.auth.manager import get_user_manager
from api.models.user import User

fastapi_users = FastAPIUsers[User, uuid.UUID](get_user_manager, [auth_backend])

current_active_user = fastapi_users.current_user(active=True)
current_optional_user = fastapi_users.current_user(optional=True)
current_superuser = fastapi_users.current_user(active=True, superuser=True)
