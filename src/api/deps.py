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


SCOPE_ALIASES: dict[str, set[str]] = {
    "heart_rate:read": {"heart_rate:read", "data:heart_rate:read"},
    "data:heart_rate:read": {"heart_rate:read", "data:heart_rate:read"},
    "heart_rate:write": {"heart_rate:write", "data:heart_rate:write"},
    "data:heart_rate:write": {"heart_rate:write", "data:heart_rate:write"},
    "profile:read": {"profile:read"},
    "media:all": {"media:all", "sync:write", "sync:read", "entries:write"},
}


async def authenticate_token_string(raw_token: str, db: AsyncSession) -> AuthContext:
    # 1. Scoped Personal Access Token (hp_pat_...)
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


def require_scope(
    required_scope: str,
) -> Callable[[AuthContext], Coroutine[Any, Any, AuthContext]]:
    async def _dependency(auth: AuthContext = Depends(get_auth_context)) -> AuthContext:
        valid_scopes = SCOPE_ALIASES.get(required_scope, {required_scope})
        if not any(s in auth.scopes for s in valid_scopes) and "*" not in auth.scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required token scope: '{required_scope}'",
            )
        return auth

    return _dependency
