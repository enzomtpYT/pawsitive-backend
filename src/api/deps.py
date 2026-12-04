from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from typing import Any, Literal

import jwt
from fastapi import Depends, Header, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.database import get_db
from src.core.security import (
    API_TOKEN_PREFIX,
    DEFAULT_SCOPES,
    decode_jwt_token,
    hash_api_token,
    now_ms,
)
from src.models.user import ApiToken, User

ACCESS_COOKIE_NAME = "pawsitive_access_token"
REFRESH_COOKIE_NAME = "pawsitive_refresh_token"


class TelemetryHTTPException(HTTPException):
    """HTTPException carrying standard error_code and error_message fields alongside detail."""

    def __init__(
        self,
        *,
        status_code: int,
        detail: str,
        error_code: str,
        error_message: str,
    ) -> None:
        super().__init__(status_code=status_code, detail=detail)
        self.error_code = error_code
        self.error_message = error_message


@dataclass
class AuthContext:
    user_id: str
    scopes: list[str]
    auth_method: Literal["jwt", "api_token"]
    token_class: Literal["interactive", "oauth2_client", "api_token"] = "interactive"
    token_id: str | None = None
    expires_at: int | None = None

    @property
    def is_interactive_jwt(self) -> bool:
        return self.auth_method == "jwt" and self.token_class == "interactive"

    def has_scope(self, required_scope: str) -> bool:
        if "*" in self.scopes:
            return True
        valid_scopes = SCOPE_ALIASES.get(required_scope, {required_scope})
        return any(s in self.scopes for s in valid_scopes)


@dataclass
class _CachedPatEntry:
    cached_at_ms: int
    token_id: str
    user_id: str
    scopes: tuple[str, ...]
    expires_at: int | None
    last_used_at: int | None


_PAT_CACHE: dict[str, _CachedPatEntry] = {}
_PAT_CACHE_TTL_MS = 30_000
_PAT_CACHE_MAX_SIZE = 1024
_LAST_USED_THROTTLE_MS = 60_000


def invalidate_api_token_cache(token_hash: str | None = None) -> None:
    """Evict one or all cached Personal Access Tokens (must be called on revoke/refresh)."""
    if token_hash is None:
        _PAT_CACHE.clear()
    else:
        _PAT_CACHE.pop(token_hash, None)


SCOPE_ALIASES: dict[str, set[str]] = {
    # Wearable Telemetry & Heart rate
    "telemetry:write": {
        "telemetry:write",
        "heart_rate:write",
        "data:heart_rate:write",
        "data:battery_level:write",
        "data:ingestion_pause:write",
        "telemetry:all",
    },
    "telemetry:read": {
        "telemetry:read",
        "heart_rate:read",
        "data:heart_rate:read",
        "data:battery_level:read",
        "data:statistics:read",
        "data:ingestion_pause:read",
        "telemetry:all",
    },
    "data:heart_rate:write": {
        "telemetry:write",
        "heart_rate:write",
        "data:heart_rate:write",
        "telemetry:all",
    },
    "heart_rate:write": {
        "telemetry:write",
        "heart_rate:write",
        "data:heart_rate:write",
        "telemetry:all",
    },
    "data:heart_rate:read": {
        "telemetry:read",
        "heart_rate:read",
        "data:heart_rate:read",
        "telemetry:all",
    },
    "heart_rate:read": {
        "telemetry:read",
        "heart_rate:read",
        "data:heart_rate:read",
        "telemetry:all",
    },
    "data:battery_level:read": {
        "data:battery_level:read",
        "telemetry:read",
        "heart_rate:read",
        "data:heart_rate:read",
        "telemetry:all",
    },
    "data:battery_level:write": {
        "data:battery_level:write",
        "telemetry:write",
        "heart_rate:write",
        "data:heart_rate:write",
        "telemetry:all",
    },
    "data:statistics:read": {
        "data:statistics:read",
        "telemetry:read",
        "heart_rate:read",
        "data:heart_rate:read",
        "diary:read",
        "diary:sync",
        "telemetry:all",
    },
    "data:ingestion_pause:read": {
        "data:ingestion_pause:read",
        "telemetry:read",
        "heart_rate:read",
        "data:heart_rate:read",
        "telemetry:all",
    },
    "data:ingestion_pause:write": {
        "data:ingestion_pause:write",
        "telemetry:write",
        "heart_rate:write",
        "data:heart_rate:write",
        "telemetry:all",
    },
    # Broadcast Widgets
    "widgets:read": {
        "widgets:read",
        "widgets:update",
        "telemetry:read",
        "telemetry:write",
        "settings:read",
        "settings:all",
        "diary:read",
        "diary:sync",
    },
    "widgets:update": {
        "widgets:update",
        "settings:write",
        "settings:all",
        "diary:sync",
    },
    # Diary & Journal Sync
    "diary:sync": {"diary:sync", "sync:write"},
    "diary:read": {"diary:read", "diary:sync", "sync:read", "sync:write"},
    "sync:read": {
        "diary:sync",
        "diary:read",
        "sync:read",
        "sync:write",
        "journal:read",
        "journal:write",
    },
    "sync:write": {"diary:sync", "sync:write", "journal:write"},
    "journal:read": {"diary:sync", "diary:read", "journal:read", "sync:read", "sync:write"},
    "journal:write": {"diary:sync", "journal:write", "sync:write"},
    # Media Permissions
    "media:all": {"diary:sync", "media:all", "media:write", "sync:write"},
    "media:read": {
        "diary:sync",
        "diary:read",
        "media:read",
        "media:all",
        "sync:read",
        "sync:write",
    },
    "media:write": {"diary:sync", "media:write", "media:all", "sync:write"},
    # User Settings & Taxonomy
    "settings:all": {"diary:sync", "settings:all", "settings:write", "sync:write"},
    "settings:read": {
        "diary:sync",
        "diary:read",
        "settings:read",
        "settings:all",
        "sync:read",
        "sync:write",
    },
    "settings:write": {"diary:sync", "settings:write", "settings:all", "sync:write"},
    # End-to-End Encryption Vault
    "e2ee:all": {
        "diary:sync",
        "e2ee:all",
        "e2ee:read",
        "e2ee:write",
        "settings:all",
        "settings:write",
        "sync:write",
    },
    "e2ee:read": {
        "diary:sync",
        "diary:read",
        "e2ee:read",
        "e2ee:write",
        "e2ee:all",
        "sync:read",
        "sync:write",
    },
    "e2ee:write": {
        "diary:sync",
        "e2ee:write",
        "e2ee:all",
        "sync:write",
    },
    # Backup & Export
    "backup:export": {"backup:export", "backup:read", "backup:all", "diary:sync"},
    "backup:all": {"backup:all"},
    "backup:read": {"backup:export", "backup:read", "backup:all"},
    "backup:write": {"backup:write", "backup:all"},
    # Profile & Identity
    "profile:read": {
        "profile:read",
        "telemetry:read",
        "heart_rate:read",
        "data:heart_rate:read",
        "diary:sync",
        "diary:read",
        "sync:read",
        "sync:write",
    },
    # Token management
    "tokens:manage": {"tokens:manage"},
}


async def authenticate_token_string(raw_token: str, db: AsyncSession) -> AuthContext:
    # 1. Scoped Personal Access Token (paw_pat_...)
    if raw_token.startswith(API_TOKEN_PREFIX):
        token_hash = hash_api_token(raw_token)
        now = now_ms()
        cached = _PAT_CACHE.get(token_hash)
        if cached is not None and (now - cached.cached_at_ms) < _PAT_CACHE_TTL_MS:
            if cached.expires_at is not None and cached.expires_at < now:
                _PAT_CACHE.pop(token_hash, None)
                raise TelemetryHTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="API token has expired",
                    error_code="7006",
                    error_message="token_expired",
                )
            return AuthContext(
                user_id=cached.user_id,
                scopes=list(cached.scopes),
                auth_method="api_token",
                token_class="api_token",
                token_id=cached.token_id,
                expires_at=cached.expires_at,
            )

        stmt = select(ApiToken).where(ApiToken.token_hash == token_hash)
        token_row = (await db.execute(stmt)).scalar_one_or_none()
        if token_row is None or token_row.is_revoked:
            _PAT_CACHE.pop(token_hash, None)
            raise TelemetryHTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked API token",
                error_code="7005",
                error_message="token_not_found",
            )
        if token_row.expires_at is not None and token_row.expires_at < now:
            _PAT_CACHE.pop(token_hash, None)
            raise TelemetryHTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API token has expired",
                error_code="7006",
                error_message="token_expired",
            )
        # Throttle last_used_at DB writes to at most once per minute (avoids 1 Hz writes)
        effective_last_used = token_row.last_used_at
        if effective_last_used is None or (now - effective_last_used) >= _LAST_USED_THROTTLE_MS:
            token_row.last_used_at = now
            await db.commit()
            effective_last_used = now

        if len(_PAT_CACHE) >= _PAT_CACHE_MAX_SIZE:
            _PAT_CACHE.clear()
        _PAT_CACHE[token_hash] = _CachedPatEntry(
            cached_at_ms=now,
            token_id=token_row.id,
            user_id=token_row.user_id,
            scopes=tuple(token_row.scopes),
            expires_at=token_row.expires_at,
            last_used_at=effective_last_used,
        )
        return AuthContext(
            user_id=token_row.user_id,
            scopes=list(token_row.scopes),
            auth_method="api_token",
            token_class="api_token",
            token_id=token_row.id,
            expires_at=token_row.expires_at,
        )

    # 2. Signed JWT Access Token
    try:
        payload = decode_jwt_token(raw_token)
    except jwt.ExpiredSignatureError as err:
        raise TelemetryHTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="JWT token has expired",
            error_code="7006",
            error_message="token_expired",
        ) from err
    except jwt.PyJWTError as err:
        raise TelemetryHTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired JWT token",
            error_code="7005",
            error_message="token_not_found",
        ) from err

    if payload.get("type") != "access":
        raise TelemetryHTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token is not an access token",
            error_code="7005",
            error_message="token_not_found",
        )

    user_id = str(payload.get("sub", "")).strip()
    if not user_id:
        raise TelemetryHTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed token subject",
            error_code="7005",
            error_message="token_not_found",
        )

    user = await db.get(User, user_id)
    if user is None:
        raise TelemetryHTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found",
            error_code="7005",
            error_message="token_not_found",
        )

    raw_iat_ms = payload.get("iat_ms")
    if isinstance(raw_iat_ms, (int, float)):
        token_iat_ms = int(raw_iat_ms)
    else:
        raw_iat = payload.get("iat")
        token_iat_ms = int(raw_iat) * 1000 if isinstance(raw_iat, (int, float)) else 0

    if user.token_valid_after > 0 and token_iat_ms < user.token_valid_after:
        raise TelemetryHTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token has been invalidated",
            error_code="7005",
            error_message="token_not_found",
        )

    raw_token_class = payload.get("token_class", "interactive")
    token_class: Literal["interactive", "oauth2_client"] = (
        "interactive" if raw_token_class == "interactive" else "oauth2_client"
    )
    raw_scopes = payload.get("scopes")
    scopes = [str(s) for s in raw_scopes] if isinstance(raw_scopes, list) else list(DEFAULT_SCOPES)
    return AuthContext(
        user_id=user.id,
        scopes=scopes,
        auth_method="jwt",
        token_class=token_class,
    )


async def get_auth_context(
    request: Request,
    authorization: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
) -> AuthContext:
    """Authenticate via Authorization: Bearer header or HttpOnly session cookie (no query token)."""
    raw_token: str | None = None
    if authorization and authorization.startswith("Bearer "):
        raw_token = authorization.removeprefix("Bearer ").strip()
    else:
        cookie_token = request.cookies.get(ACCESS_COOKIE_NAME)
        if cookie_token:
            raw_token = cookie_token.strip()

    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer token or session cookie",
        )

    return await authenticate_token_string(raw_token, db)


async def get_telemetry_auth_context(
    request: Request,
    authorization: str | None = Header(default=None),
    access_token: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
) -> AuthContext:
    """Authenticate telemetry & wire-compat routes (header, ?access_token=, or cookie)."""
    raw_token: str | None = None
    if authorization and authorization.startswith("Bearer "):
        raw_token = authorization.removeprefix("Bearer ").strip()
    elif access_token:
        raw_token = access_token.strip()
    elif request.cookies.get(ACCESS_COOKIE_NAME):
        raw_token = (request.cookies.get(ACCESS_COOKIE_NAME) or "").strip()

    if not raw_token:
        raise TelemetryHTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer token or access_token parameter",
            error_code="7009",
            error_message="missing_authorization_header",
        )

    return await authenticate_token_string(raw_token, db)


def require_token_minting_permission(
    auth: AuthContext = Depends(get_auth_context),
) -> AuthContext:
    """Ensure token creation is only allowed for interactive JWT sessions or tokens:manage."""
    if auth.is_interactive_jwt or "tokens:manage" in auth.scopes or "*" in auth.scopes:
        return auth
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Token creation requires an interactive session or 'tokens:manage' scope",
    )


def require_scope(
    required_scope: str,
) -> Callable[[AuthContext], Coroutine[Any, Any, AuthContext]]:
    async def _dependency(auth: AuthContext = Depends(get_auth_context)) -> AuthContext:
        if not auth.has_scope(required_scope):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required token scope: '{required_scope}'",
            )
        return auth

    return _dependency


def require_telemetry_scope(
    required_scope: str,
) -> Callable[[AuthContext], Coroutine[Any, Any, AuthContext]]:
    async def _dependency(
        auth: AuthContext = Depends(get_telemetry_auth_context),
    ) -> AuthContext:
        if not auth.has_scope(required_scope):
            raise TelemetryHTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required token scope: '{required_scope}'",
                error_code="7011",
                error_message="error_invalid_scope",
            )
        return auth

    return _dependency
