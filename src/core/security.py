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
    "profile:read",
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


def create_refresh_token(subject: str, jti: str | None = None) -> tuple[str, str, int]:
    settings = get_settings()
    now_sec = int(time.time())
    if not jti:
        jti = str(uuid.uuid4())
    expires_at_ms = (now_sec + (settings.refresh_token_expire_days * 86400)) * 1000
    payload: dict[str, Any] = {
        "sub": subject,
        "type": "refresh",
        "jti": jti,
        "iat": now_sec,
        "exp": now_sec + (settings.refresh_token_expire_days * 86400),
    }
    token = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return token, jti, expires_at_ms


def decode_jwt_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    decoded: dict[str, Any] = jwt.decode(
        token,
        settings.jwt_secret_key,
        algorithms=[settings.jwt_algorithm],
    )
    return decoded


def generate_api_token() -> tuple[str, str, str]:
    """Generate a new Personal Access Token.

    Returns:
        (raw_token, token_prefix, token_sha256_hash)
    """
    random_part = secrets.token_urlsafe(32)
    raw_token = f"{API_TOKEN_PREFIX}{random_part}"
    prefix = raw_token[:15]
    token_hash = hash_api_token(raw_token)
    return raw_token, prefix, token_hash


def hash_api_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
