from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from typing import Any, Literal

import jwt
from fastapi import Depends, Header, HTTPException, Query, status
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


@dataclass
class AuthContext:
    user_id: str
    scopes: list[str]
    auth_method: Literal["jwt", "api_token"]

    def has_scope(self, required_scope: str) -> bool:
        if "*" in self.scopes:
            return True
        valid_scopes = SCOPE_ALIASES.get(required_scope, {required_scope})
        return any(s in self.scopes for s in valid_scopes)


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
        stmt = select(ApiToken).where(ApiToken.token_hash == token_hash)
        token_row = (await db.execute(stmt)).scalar_one_or_none()
        if token_row is None or token_row.is_revoked:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked API token",
            )
        now = now_ms()
        if token_row.expires_at is not None and token_row.expires_at < now:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API token has expired",
            )
        token_row.last_used_at = now
        await db.commit()
        return AuthContext(
            user_id=token_row.user_id,
            scopes=list(token_row.scopes),
            auth_method="api_token",
        )

    # 2. Signed JWT Access Token
    try:
        payload = decode_jwt_token(raw_token)
    except jwt.PyJWTError as err:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired JWT token",
        ) from err

    if payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token is not an access token",
        )

    user_id = str(payload.get("sub", "")).strip()
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed token subject",
        )

    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found",
        )

    raw_scopes = payload.get("scopes")
    scopes = [str(s) for s in raw_scopes] if isinstance(raw_scopes, list) else list(DEFAULT_SCOPES)
    return AuthContext(user_id=user.id, scopes=scopes, auth_method="jwt")


async def get_auth_context(
    authorization: str | None = Header(default=None),
    access_token: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
) -> AuthContext:
    raw_token: str | None = None
    if authorization and authorization.startswith("Bearer "):
        raw_token = authorization.removeprefix("Bearer ").strip()
    elif access_token:
        raw_token = access_token.strip()

    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer token or access_token parameter",
        )

    return await authenticate_token_string(raw_token, db)


def require_token_minting_permission(
    auth: AuthContext = Depends(get_auth_context),
) -> AuthContext:
    """Ensure token creation is only allowed for interactive sessions or tokens:manage."""
    if auth.auth_method == "jwt" or "tokens:manage" in auth.scopes or "*" in auth.scopes:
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
