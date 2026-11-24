import secrets
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.config import get_settings
from src.core.security import (
    create_access_token,
    create_refresh_token,
    decode_jwt_token,
    generate_api_token,
    now_ms,
)
from src.models.user import ApiToken, OAuthAccount, RefreshToken, User, UserSettings
from src.schemas.auth import (
    ApiTokenCreatedResponse,
    ApiTokenCreateRequest,
    ApiTokenInfoSchema,
    AuthTokenResponse,
    OAuthAuthorizeResponse,
    OAuthProvider,
    UserProfileSchema,
)

DISCORD_AUTH_URL = "https://discord.com/api/oauth2/authorize"
DISCORD_TOKEN_URL = "https://discord.com/api/oauth2/token"
DISCORD_USER_URL = "https://discord.com/api/users/@me"

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USER_URL = "https://www.googleapis.com/oauth2/v2/userinfo"

VALID_API_SCOPES: set[str] = {
    # 5 Consolidated Intent-Based Scopes
    "telemetry:write",
    "telemetry:read",
    "diary:read",
    "diary:sync",
    "backup:export",
    "*",
    # Legacy & Granular Scopes for Backwards Compatibility
    "sync:read",
    "sync:write",
    "heart_rate:read",
    "heart_rate:write",
    "journal:read",
    "journal:write",
    "media:read",
    "media:write",
    "backup:read",
    "backup:write",
    "settings:read",
    "settings:write",
    "e2ee:read",
    "e2ee:write",
    "e2ee:all",
    "profile:read",
    "tokens:manage",
    "backup:all",
    "media:all",
    "settings:all",
    "telemetry:all",
    "data:heart_rate:read",
    "data:heart_rate:write",
    "data:battery_level:read",
    "data:battery_level:write",
    "data:statistics:read",
    "data:ingestion_pause:read",
    "data:ingestion_pause:write",
    "widgets:read",
    "widgets:update",
}


class AuthService:
    @staticmethod
    def build_oauth_authorize_url(
        provider: OAuthProvider,
        redirect_uri: str | None = None,
        code_challenge: str | None = None,
        code_challenge_method: str | None = None,
    ) -> OAuthAuthorizeResponse:
        settings = get_settings()
        state = secrets.token_urlsafe(24)

        if provider == "voidauth":
            base_url = settings.voidauth_base_url.rstrip("/")
            target_redirect = redirect_uri or settings.voidauth_redirect_uri
            params: dict[str, str] = {
                "client_id": settings.voidauth_client_id or "voidauth_client_id_unconfigured",
                "redirect_uri": target_redirect,
                "response_type": "code",
                "scope": "openid profile email",
                "state": state,
            }
            if code_challenge:
                params["code_challenge"] = code_challenge
                params["code_challenge_method"] = code_challenge_method or "S256"
            url = f"{base_url}/oidc/auth?{urlencode(params)}"
            return OAuthAuthorizeResponse(provider="voidauth", authorization_url=url, state=state)

        if provider == "discord":
            target_redirect = redirect_uri or settings.discord_redirect_uri
            params = {
                "client_id": settings.discord_client_id or "discord_client_id_unconfigured",
                "redirect_uri": target_redirect,
                "response_type": "code",
                "scope": "identify email",
                "state": state,
            }
            url = f"{DISCORD_AUTH_URL}?{urlencode(params)}"
            return OAuthAuthorizeResponse(provider="discord", authorization_url=url, state=state)

        target_redirect = redirect_uri or settings.google_redirect_uri
        params = {
            "client_id": settings.google_client_id or "google_client_id_unconfigured",
            "redirect_uri": target_redirect,
            "response_type": "code",
            "scope": "openid email profile",
            "access_type": "offline",
            "state": state,
        }
        url = f"{GOOGLE_AUTH_URL}?{urlencode(params)}"
        return OAuthAuthorizeResponse(provider="google", authorization_url=url, state=state)

    @staticmethod
    async def exchange_oauth_code(
        db: AsyncSession,
        provider: OAuthProvider,
        code: str,
        redirect_uri: str | None = None,
        code_verifier: str | None = None,
    ) -> AuthTokenResponse:
        provider_info = await AuthService._fetch_provider_identity(
            provider, code, redirect_uri, code_verifier
        )
        user = await AuthService.upsert_oauth_user(
            db=db,
            provider=provider,
            provider_user_id=provider_info["id"],
            email=provider_info.get("email"),
            username=provider_info["username"],
            avatar_url=provider_info.get("avatar_url"),
        )
        return await AuthService.issue_tokens_for_user(db, user)

    @staticmethod
    async def _fetch_provider_identity(
        provider: OAuthProvider,
        code: str,
        redirect_uri: str | None = None,
        code_verifier: str | None = None,
    ) -> dict[str, Any]:
        settings = get_settings()

        # In development/testing environments, allow deterministic mock exchange for fixtures
        is_test_auth = settings.allow_mock_auth or settings.environment == "testing"
        if code.startswith("mock_code_") and is_test_auth:
            suffix = code.removeprefix("mock_code_") or "default"
            return {
                "id": f"{provider}_{suffix}",
                "email": f"{suffix}@{provider}.example.com",
                "username": f"{provider.capitalize()}User_{suffix}",
                "avatar_url": None,
            }

        async with httpx.AsyncClient(timeout=10.0) as client:
            if provider == "voidauth":
                if not settings.voidauth_client_id or not settings.voidauth_client_secret:
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="VoidAuth OIDC credentials are not configured on the server",
                    )
                base_url = settings.voidauth_base_url.rstrip("/")
                token_data: dict[str, str] = {
                    "client_id": settings.voidauth_client_id,
                    "client_secret": settings.voidauth_client_secret,
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": redirect_uri or settings.voidauth_redirect_uri,
                }
                if code_verifier:
                    token_data["code_verifier"] = code_verifier

                token_res = await client.post(
                    f"{base_url}/oidc/token",
                    data=token_data,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                if token_res.status_code != 200:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Failed to exchange VoidAuth authorization code: {token_res.text}",
                    )
                token_json = token_res.json()
                access_tok = token_json.get("access_token")
                id_tok = token_json.get("id_token")

                user_data: dict[str, Any] = {}
                if access_tok:
                    user_res = await client.get(
                        f"{base_url}/oidc/me",
                        headers={"Authorization": f"Bearer {access_tok}"},
                    )
                    if user_res.status_code == 200:
                        user_data = user_res.json()

                if not user_data.get("sub") and id_tok:
                    claims = jwt.decode(id_tok, options={"verify_signature": False})
                    user_data = {**claims, **user_data}

                user_id = str(user_data.get("sub") or user_data.get("id") or "")
                if not user_id:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Failed to resolve VoidAuth user subject identifier",
                    )
                username = (
                    user_data.get("preferred_username")
                    or user_data.get("name")
                    or user_data.get("email")
                    or f"voidauth_{user_id[:8]}"
                )
                return {
                    "id": user_id,
                    "email": user_data.get("email"),
                    "username": str(username),
                    "avatar_url": user_data.get("picture") or user_data.get("avatar"),
                }

            if provider == "discord":
                if not settings.discord_client_id or not settings.discord_client_secret:
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="Discord OAuth credentials are not configured on the server",
                    )
                token_res = await client.post(
                    DISCORD_TOKEN_URL,
                    data={
                        "client_id": settings.discord_client_id,
                        "client_secret": settings.discord_client_secret,
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": redirect_uri or settings.discord_redirect_uri,
                    },
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                if token_res.status_code != 200:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Failed to exchange Discord authorization code",
                    )
                access_tok = token_res.json().get("access_token")
                user_res = await client.get(
                    DISCORD_USER_URL,
                    headers={"Authorization": f"Bearer {access_tok}"},
                )
                if user_res.status_code != 200:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Failed to fetch Discord user profile",
                    )
                data = user_res.json()
                user_id = str(data["id"])
                username = data.get("global_name") or data.get("username") or f"discord_{user_id}"
                avatar = data.get("avatar")
                avatar_url = (
                    f"https://cdn.discordapp.com/avatars/{user_id}/{avatar}.png" if avatar else None
                )
                return {
                    "id": user_id,
                    "email": data.get("email"),
                    "username": str(username),
                    "avatar_url": avatar_url,
                }

            # Google provider
            if not settings.google_client_id or not settings.google_client_secret:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Google OAuth credentials are not configured on the server",
                )
            token_res = await client.post(
                GOOGLE_TOKEN_URL,
                data={
                    "client_id": settings.google_client_id,
                    "client_secret": settings.google_client_secret,
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": redirect_uri or settings.google_redirect_uri,
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if token_res.status_code != 200:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Failed to exchange Google authorization code",
                )
            access_tok = token_res.json().get("access_token")
            user_res = await client.get(
                GOOGLE_USER_URL,
                headers={"Authorization": f"Bearer {access_tok}"},
            )
            if user_res.status_code != 200:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Failed to fetch Google user profile",
                )
            data = user_res.json()
            user_id = str(data["id"])
            return {
                "id": user_id,
                "email": data.get("email"),
                "username": data.get("name") or data.get("email") or f"google_{user_id}",
                "avatar_url": data.get("picture"),
            }

    @staticmethod
    async def upsert_oauth_user(
        db: AsyncSession,
        provider: str,
        provider_user_id: str,
        email: str | None,
        username: str,
        avatar_url: str | None,
    ) -> User:
        now = now_ms()
        stmt = select(OAuthAccount).where(
            OAuthAccount.provider == provider,
            OAuthAccount.provider_user_id == provider_user_id,
        )
        oauth_acc = (await db.execute(stmt)).scalar_one_or_none()

        if oauth_acc is not None:
            user = await db.get(User, oauth_acc.user_id)
            if user is not None:
                user.username = username
                if email:
                    user.email = email
                if avatar_url:
                    user.avatar_url = avatar_url
                user.updated_at = now
                oauth_acc.updated_at = now
                await db.commit()
                await db.refresh(user)
                return user

        # Check if user with same email already exists to link account
        user: User | None = None
        if email:
            email_stmt = select(User).where(User.email == email)
            user = (await db.execute(email_stmt)).scalar_one_or_none()

        if user is None:
            user = User(
                email=email,
                username=username,
                avatar_url=avatar_url,
                created_at=now,
                updated_at=now,
            )
            db.add(user)
            await db.flush()

            # Initialize default UserSettings with updated_at=0 so client sync wins
            settings_row = UserSettings(
                user_id=user.id,
                theme_mode="system",
                is_amoled=False,
                active_palette_id="classic",
                biometric_lock_enabled=False,
                extra_prefs={},
                updated_at=0,
            )
            db.add(settings_row)

        new_oauth = OAuthAccount(
            user_id=user.id,
            provider=provider,
            provider_user_id=provider_user_id,
            provider_email=email,
            provider_username=username,
            created_at=now,
            updated_at=now,
        )
        db.add(new_oauth)
        await db.commit()
        await db.refresh(user)
        return user

    @staticmethod
    async def issue_tokens_for_user(db: AsyncSession, user: User) -> AuthTokenResponse:
        settings = get_settings()
        access_token = create_access_token(subject=user.id)
        refresh_token, jti, expires_at_ms = create_refresh_token(subject=user.id)

        # DB-backed tracking of active JTI for single-use rotation
        db_refresh = RefreshToken(
            user_id=user.id,
            jti=jti,
            expires_at=expires_at_ms,
            is_revoked=False,
            created_at=now_ms(),
        )
        db.add(db_refresh)
        await db.commit()

        return AuthTokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            token_type="Bearer",
            expires_in=settings.access_token_expire_minutes * 60,
            user=UserProfileSchema.model_validate(user),
        )

    @staticmethod
    async def refresh_user_tokens(db: AsyncSession, refresh_token: str) -> AuthTokenResponse:
        try:
            payload = decode_jwt_token(refresh_token)
        except jwt.PyJWTError as err:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired refresh token",
            ) from err

        if payload.get("type") != "refresh":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token is not a refresh token",
            )

        user_id = str(payload.get("sub", "")).strip()
        jti = payload.get("jti")
        if not jti:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token missing JTI identifier",
            )

        stmt = select(RefreshToken).where(RefreshToken.jti == jti)
        stored_token = (await db.execute(stmt)).scalar_one_or_none()

        if stored_token is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token not recognized",
            )

        if stored_token.is_revoked:
            # Token reuse detected: invalidate all sessions for this user
            revoke_all_stmt = select(RefreshToken).where(
                RefreshToken.user_id == user_id, RefreshToken.is_revoked.is_(False)
            )
            all_user_tokens = (await db.execute(revoke_all_stmt)).scalars().all()
            for tok in all_user_tokens:
                tok.is_revoked = True
                tok.revoked_at = now_ms()
            await db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Revoked refresh token reuse detected. All sessions invalidated.",
            )

        if stored_token.expires_at < now_ms():
            stored_token.is_revoked = True
            stored_token.revoked_at = now_ms()
            await db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token has expired",
            )

        user = await db.get(User, user_id)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User account no longer exists",
            )

        # Single-use rotation: revoke used token, then issue new pair
        stored_token.is_revoked = True
        stored_token.revoked_at = now_ms()

        return await AuthService.issue_tokens_for_user(db, user)

    @staticmethod
    async def create_user_api_token(
        db: AsyncSession,
        user_id: str,
        req: ApiTokenCreateRequest,
        caller_scopes: list[str] | None = None,
        caller_is_jwt: bool = True,
    ) -> ApiTokenCreatedResponse:
        for s in req.scopes:
            if s not in VALID_API_SCOPES:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid scope '{s}'",
                )

        if not caller_is_jwt and caller_scopes is not None and "*" not in caller_scopes:
            for s in req.scopes:
                if s not in caller_scopes:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=f"Cannot grant scope '{s}' not held by caller token",
                    )

        raw_token, prefix, token_hash = generate_api_token()
        now = now_ms()
        expires_at = (
            now + (req.expires_in_days * 86400 * 1000) if req.expires_in_days is not None else None
        )
        api_token = ApiToken(
            user_id=user_id,
            name=req.name,
            token_prefix=prefix,
            token_hash=token_hash,
            scopes=req.scopes,
            expires_at=expires_at,
            is_revoked=False,
            created_at=now,
        )
        db.add(api_token)
        await db.commit()
        await db.refresh(api_token)

        return ApiTokenCreatedResponse(
            id=api_token.id,
            name=api_token.name,
            token_prefix=api_token.token_prefix,
            scopes=api_token.scopes,
            last_used_at=api_token.last_used_at,
            expires_at=api_token.expires_at,
            is_revoked=api_token.is_revoked,
            created_at=api_token.created_at,
            raw_token=raw_token,
        )

    @staticmethod
    async def list_user_api_tokens(db: AsyncSession, user_id: str) -> list[ApiTokenInfoSchema]:
        stmt = (
            select(ApiToken)
            .where(ApiToken.user_id == user_id, ApiToken.is_revoked.is_(False))
            .order_by(ApiToken.created_at.desc())
        )
        rows = (await db.execute(stmt)).scalars().all()
        return [ApiTokenInfoSchema.model_validate(r) for r in rows]

    @staticmethod
    async def revoke_user_api_token(db: AsyncSession, user_id: str, token_id: str) -> bool:
        from src.api.deps import invalidate_api_token_cache

        stmt = select(ApiToken).where(ApiToken.id == token_id, ApiToken.user_id == user_id)
        token_row = (await db.execute(stmt)).scalar_one_or_none()
        if token_row is None:
            return False
        token_hash = token_row.token_hash
        await db.delete(token_row)
        await db.commit()
        invalidate_api_token_cache(token_hash)
        return True

    @staticmethod
    async def refresh_user_api_token(
        db: AsyncSession,
        user_id: str,
        token_id: str,
        expires_in_days: int | None = None,
    ) -> ApiTokenCreatedResponse:
        from src.api.deps import invalidate_api_token_cache

        stmt = select(ApiToken).where(
            ApiToken.id == token_id,
            ApiToken.user_id == user_id,
            ApiToken.is_revoked.is_(False),
        )
        token_row = (await db.execute(stmt)).scalar_one_or_none()
        if token_row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="API token not found",
            )

        old_token_hash = token_row.token_hash
        raw_token, prefix, token_hash = generate_api_token()
        now = now_ms()
        if expires_in_days is not None:
            expires_at = now + (expires_in_days * 86400 * 1000)
        elif token_row.expires_at is not None and token_row.created_at is not None:
            prev_duration = max(token_row.expires_at - token_row.created_at, 86400 * 1000)
            expires_at = now + prev_duration
        else:
            expires_at = now + (30 * 86400 * 1000)

        token_row.token_prefix = prefix
        token_row.token_hash = token_hash
        token_row.expires_at = expires_at
        token_row.last_used_at = None
        token_row.created_at = now

        await db.commit()
        await db.refresh(token_row)
        invalidate_api_token_cache(old_token_hash)

        return ApiTokenCreatedResponse(
            id=token_row.id,
            name=token_row.name,
            token_prefix=token_row.token_prefix,
            scopes=token_row.scopes,
            last_used_at=token_row.last_used_at,
            expires_at=token_row.expires_at,
            is_revoked=token_row.is_revoked,
            created_at=token_row.created_at,
            raw_token=raw_token,
        )
