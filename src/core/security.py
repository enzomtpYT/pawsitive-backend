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
    token_class: str = "interactive",
    client_id: str | None = None,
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
        "jti": uuid.uuid4().hex,
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "type": "access",
        "token_class": token_class,
        "scopes": scopes if scopes is not None else DEFAULT_SCOPES,
        "iat": now_sec,
        "iat_ms": now_ms(),
        "exp": now_sec + (expire_minutes * 60),
    }
    if client_id is not None:
        payload["client_id"] = client_id
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def create_refresh_token(
    subject: str,
    expires_delta_days: int | None = None,
    token_class: str = "interactive",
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
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "type": "refresh",
        "token_class": token_class,
        "iat": now_sec,
        "iat_ms": now_ms(),
        "exp": now_sec + (expire_days * 86400),
    }
    encoded = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return encoded, jti, expires_at_ms


def create_oauth_state_token(provider: str, redirect_uri: str) -> str:
    """Mint a short-lived signed OAuth2 Login CSRF state token bound to provider & redirect_uri."""
    settings = get_settings()
    now_sec = int(time.time())
    payload: dict[str, Any] = {
        "type": "oauth_state",
        "provider": provider,
        "redirect_uri": redirect_uri,
        "nonce": secrets.token_urlsafe(16),
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": now_sec,
        "exp": now_sec + 600,
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def verify_oauth_state_token(
    state: str,
    expected_provider: str,
    expected_redirect_uri: str | None = None,
) -> dict[str, Any]:
    payload = decode_jwt_token(state)
    if payload.get("type") != "oauth_state":
        raise jwt.InvalidTokenError("Invalid state token type")
    if payload.get("provider") != expected_provider:
        raise jwt.InvalidTokenError("OAuth state provider mismatch")
    if expected_redirect_uri and payload.get("redirect_uri") != expected_redirect_uri:
        raise jwt.InvalidTokenError("OAuth state redirect_uri mismatch")
    return payload


def create_consent_csrf_token(
    nonce: str,
    client_id: str,
    redirect_uri: str,
    scope: str,
    response_type: str,
    response_mode: str = "fragment",
) -> str:
    """Mint a short-lived signed CSRF token for /oauth2/authorize consent approval."""
    settings = get_settings()
    now_sec = int(time.time())
    payload: dict[str, Any] = {
        "type": "oauth2_consent_csrf",
        "nonce": nonce,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "response_type": response_type,
        "response_mode": response_mode,
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": now_sec,
        "exp": now_sec + 600,
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def create_device_csrf_token(nonce: str) -> str:
    """Mint a short-lived signed CSRF token for /oauth2/device verification approval."""
    settings = get_settings()
    now_sec = int(time.time())
    payload: dict[str, Any] = {
        "type": "oauth2_device_csrf",
        "nonce": nonce,
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": now_sec,
        "exp": now_sec + 600,
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def create_oauth2_consent_session_token(
    subject: str,
    scopes: list[str],
    token_class: str = "api_token",
    expires_delta_seconds: int = 30 * 86400,
) -> str:
    """Mint a scoped OAuth2 consent-only browser session JWT (rejected by diary/admin APIs)."""
    settings = get_settings()
    now_sec = int(time.time())
    ttl = max(60, min(expires_delta_seconds, 30 * 86400))
    payload: dict[str, Any] = {
        "sub": subject,
        "jti": uuid.uuid4().hex,
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "type": "oauth2_consent_session",
        "token_class": token_class,
        "scopes": list(scopes),
        "iat": now_sec,
        "iat_ms": now_ms(),
        "exp": now_sec + ttl,
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


_DEVICE_USER_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"


def generate_device_user_code() -> str:
    """Generate a human-readable RFC 8628 user code formatted as XXXX-XXXX."""
    chars = "".join(secrets.choice(_DEVICE_USER_CODE_ALPHABET) for _ in range(8))
    return f"{chars[:4]}-{chars[4:]}"


def generate_device_code() -> tuple[str, str]:
    """Generate a high-entropy RFC 8628 device_code and its SHA-256 hex digest."""
    raw_code = secrets.token_urlsafe(32)
    return raw_code, hash_api_token(raw_code)


def decode_jwt_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    return jwt.decode(
        token,
        settings.jwt_secret_key,
        algorithms=[settings.jwt_algorithm],
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
    )


def generate_api_token() -> tuple[str, str, str]:
    raw_secret = secrets.token_urlsafe(32)
    raw_token = f"{API_TOKEN_PREFIX}{raw_secret}"
    prefix = raw_token[:12]
    token_hash = hash_api_token(raw_token)
    return raw_token, prefix, token_hash


def hash_api_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
