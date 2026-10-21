import hashlib
import secrets
import time
import uuid
from typing import Any

import jwt

from src.core.config import get_settings

API_TOKEN_PREFIX = "paw_pat_"

# Standard scopes for Pawsitive sync, backup, and wearable heart-rate integration
DEFAULT_SCOPES = [
    "sync:read",
    "sync:write",
    "backup:all",
    "media:all",
    "settings:all",
    "heart_rate:read",
    "heart_rate:write",
    "data:heart_rate:read",
    "data:heart_rate:write",
    "data:battery_level:read",
    "data:battery_level:write",
    "data:statistics:read",
    "data:ingestion_pause:read",
    "data:ingestion_pause:write",
    "widgets:read",
    "widgets:update",
    "profile:read",
    "e2ee:read",
    "e2ee:write",
    "telemetry:write",
    "telemetry:read",
    "diary:read",
    "diary:sync",
    "backup:export",
]


def now_ms() -> int:
    """Current UTC epoch timestamp in milliseconds."""
    return int(time.time() * 1000)


def create_access_token(
    subject: str,
    scopes: list[str] | None = None,
    expires_delta_minutes: int | None = None,
) -> str:
    settings = get_settings()
    expire_minutes = (
        expires_delta_minutes
        if expires_delta_minutes is not None
        else settings.access_token_expire_minutes
    )
    now_sec = int(time.time())
    payload: dict[str, Any] = {
        "sub": subject,
        "type": "access",
        "scopes": scopes if scopes is not None else DEFAULT_SCOPES,
        "iat": now_sec,
        "exp": now_sec + (expire_minutes * 60),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def create_refresh_token(
    subject: str,
    expires_delta_days: int | None = None,
) -> tuple[str, str, int]:
    settings = get_settings()
    expire_days = (
        expires_delta_days if expires_delta_days is not None else settings.refresh_token_expire_days
    )
    jti = uuid.uuid4().hex
    now_sec = int(time.time())
    expires_at_ms = (now_sec + (expire_days * 86400)) * 1000
    payload: dict[str, Any] = {
        "sub": subject,
        "jti": jti,
        "type": "refresh",
        "iat": now_sec,
        "exp": now_sec + (expire_days * 86400),
    }
    encoded = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return encoded, jti, expires_at_ms


def decode_jwt_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    return jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])


def generate_api_token() -> tuple[str, str, str]:
    raw_secret = secrets.token_urlsafe(32)
    raw_token = f"{API_TOKEN_PREFIX}{raw_secret}"
    prefix = raw_token[:12]
    token_hash = hash_api_token(raw_token)
    return raw_token, prefix, token_hash


def hash_api_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
