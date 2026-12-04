import re
from collections.abc import Callable
from typing import Any, Literal
from urllib.parse import urlencode, urlparse

import httpx
import jwt
from fastapi import HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.config import get_settings
from src.core.logging import log_security_audit
from src.core.security import (
    API_TOKEN_PREFIX,
    DEFAULT_SCOPES,
    create_access_token,
    create_oauth_state_token,
    create_refresh_token,
    decode_jwt_token,
    generate_api_token,
    generate_device_code,
    generate_device_user_code,
    hash_api_token,
    now_ms,
    verify_oauth_state_token,
)
from src.models.entry import EntryAudioModel, EntryPhotoModel
from src.models.user import (
    ApiToken,
    OAuthAccount,
    OAuthDeviceCode,
    RefreshToken,
    User,
    UserSettings,
)
from src.schemas.auth import (
    ApiTokenCreatedResponse,
    ApiTokenCreateRequest,
    ApiTokenInfoSchema,
    AuthTokenResponse,
    LinkedProviderSchema,
    OAuthAuthorizeResponse,
    OAuthProvider,
    SessionInfoSchema,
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


_CUSTOM_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*$")
_BLOCKED_CUSTOM_SCHEMES: frozenset[str] = frozenset(
    {
        "http",
        "https",
        "javascript",
        "data",
        "file",
        "vbscript",
        "blob",
        "about",
        "ws",
        "wss",
    }
)
_DEVICE_CODE_TTL_SECONDS = 600
_DEVICE_CODE_INTERVAL_SECONDS = 5


class AuthService:
    @staticmethod
    def get_allowed_redirect_hosts() -> set[str]:
        settings = get_settings()
        hosts: set[str] = {"localhost", "127.0.0.1"}
        for host in settings.oauth_allowed_redirect_hosts:
            cleaned = host.strip().lower()
            if cleaned:
                hosts.add(cleaned)
        for origin in settings.cors_origins:
            if origin == "*":
                continue
            parsed = urlparse(origin)
            if parsed.hostname:
                hosts.add(parsed.hostname.lower())
        for configured_uri in (
            settings.voidauth_redirect_uri,
            settings.discord_redirect_uri,
            settings.google_redirect_uri,
        ):
            if configured_uri:
                parsed = urlparse(configured_uri)
                if parsed.hostname:
                    hosts.add(parsed.hostname.lower())
        return hosts

    @staticmethod
    def validate_redirect_uri(redirect_uri: str) -> str:
        if not redirect_uri or any(
            ch.isspace() or ch in "\\#" or ord(ch) < 32 or ord(ch) == 127 for ch in redirect_uri
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or unauthorized redirect_uri",
            )
        parsed = urlparse(redirect_uri)
        scheme = (parsed.scheme or "").lower()
        if not scheme:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or unauthorized redirect_uri",
            )

        if scheme in ("http", "https"):
            allowed_hosts = AuthService.get_allowed_redirect_hosts()
            if (
                not parsed.netloc
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.hostname.lower() not in allowed_hosts
            ):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid or unauthorized redirect_uri",
                )
            return redirect_uri

        if (
            scheme not in _BLOCKED_CUSTOM_SCHEMES
            and _CUSTOM_SCHEME_RE.match(scheme)
            and (bool(parsed.netloc.strip()) or bool(parsed.path.strip("/")))
        ):
            return redirect_uri

        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or unauthorized redirect_uri",
        )

    @staticmethod
    def build_oauth_authorize_url(
        provider: OAuthProvider,
        redirect_uri: str | None = None,
        code_challenge: str | None = None,
        code_challenge_method: str | None = None,
    ) -> OAuthAuthorizeResponse:
        settings = get_settings()

        if provider == "voidauth":
            base_url = settings.voidauth_base_url.rstrip("/")
            target_redirect = AuthService.validate_redirect_uri(
                redirect_uri or settings.voidauth_redirect_uri
            )
            state = create_oauth_state_token(provider="voidauth", redirect_uri=target_redirect)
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
            target_redirect = AuthService.validate_redirect_uri(
                redirect_uri or settings.discord_redirect_uri
            )
            state = create_oauth_state_token(provider="discord", redirect_uri=target_redirect)
            params = {
                "client_id": settings.discord_client_id or "discord_client_id_unconfigured",
                "redirect_uri": target_redirect,
                "response_type": "code",
                "scope": "identify email",
                "state": state,
            }
            url = f"{DISCORD_AUTH_URL}?{urlencode(params)}"
            return OAuthAuthorizeResponse(provider="discord", authorization_url=url, state=state)

        target_redirect = AuthService.validate_redirect_uri(
            redirect_uri or settings.google_redirect_uri
        )
        state = create_oauth_state_token(provider="google", redirect_uri=target_redirect)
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
        state: str | None = None,
    ) -> AuthTokenResponse:
        settings = get_settings()
        validated_redirect = (
            AuthService.validate_redirect_uri(redirect_uri) if redirect_uri else None
        )
        is_mock = (
            settings.environment != "production"
            and (settings.allow_mock_auth or settings.environment == "testing")
            and code.startswith("mock_code_")
        )
        if not is_mock or state is not None:
            if not state:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Missing OAuth2 state parameter",
                )
            try:
                verify_oauth_state_token(
                    state=state,
                    expected_provider=provider,
                    expected_redirect_uri=validated_redirect,
                )
            except jwt.PyJWTError as err:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid or expired OAuth2 state parameter",
                ) from err

        provider_info = await AuthService._fetch_provider_identity(
            provider, code, validated_redirect, code_verifier
        )
        user = await AuthService.upsert_oauth_user(
            db=db,
            provider=provider,
            provider_user_id=provider_info["id"],
            email=provider_info.get("email"),
            email_verified=bool(provider_info.get("email_verified", False)),
            username=provider_info["username"],
            avatar_url=provider_info.get("avatar_url"),
        )
        return await AuthService.issue_tokens_for_user(db, user)

    @staticmethod
    async def _verify_oidc_id_token(
        client: httpx.AsyncClient,
        base_url: str,
        id_token: str,
        audience: str,
    ) -> dict[str, Any]:
        jwks_uri = f"{base_url}/oidc/jwks"
        expected_issuer: str | None = None
        try:
            disc_res = await client.get(f"{base_url}/.well-known/openid-configuration")
            if disc_res.status_code == 200:
                disc = disc_res.json()
                if isinstance(disc, dict):
                    if isinstance(disc.get("jwks_uri"), str) and disc["jwks_uri"]:
                        jwks_uri = disc["jwks_uri"]
                    if isinstance(disc.get("issuer"), str) and disc["issuer"]:
                        expected_issuer = disc["issuer"]
        except httpx.HTTPError:
            pass

        try:
            jwks_res = await client.get(jwks_uri)
            if jwks_res.status_code != 200:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Failed to fetch OIDC JWKS keys",
                )
            jwk_set = jwt.PyJWKSet.from_dict(jwks_res.json())
            unverified_header = jwt.get_unverified_header(id_token)
            kid = unverified_header.get("kid")
            signing_key = None
            if kid:
                for key in jwk_set.keys:
                    if key.key_id == kid:
                        signing_key = key
                        break
            elif len(jwk_set.keys) == 1:
                signing_key = jwk_set.keys[0]
            if signing_key is None:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="No matching OIDC signing key found for ID token",
                )
            decode_kwargs: dict[str, Any] = {
                "algorithms": ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA"],
                "audience": audience,
            }
            if expected_issuer:
                decode_kwargs["issuer"] = expected_issuer
            claims: dict[str, Any] = jwt.decode(id_token, signing_key.key, **decode_kwargs)
            return claims
        except HTTPException:
            raise
        except (jwt.PyJWTError, httpx.HTTPError, ValueError, KeyError) as err:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Failed to verify OIDC ID token signature",
            ) from err

    @staticmethod
    async def _fetch_provider_identity(
        provider: OAuthProvider,
        code: str,
        redirect_uri: str | None = None,
        code_verifier: str | None = None,
    ) -> dict[str, Any]:
        settings = get_settings()

        # In non-production environments only, allow deterministic mock exchange for fixtures
        is_test_auth = settings.environment != "production" and (
            settings.allow_mock_auth or settings.environment == "testing"
        )
        if code.startswith("mock_code_") and is_test_auth:
            suffix = code.removeprefix("mock_code_") or "default"
            return {
                "id": f"{provider}_{suffix}",
                "email": f"{suffix}@{provider}.example.com",
                "email_verified": True,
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
                        detail="Failed to exchange VoidAuth authorization code",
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
                    claims = await AuthService._verify_oidc_id_token(
                        client=client,
                        base_url=base_url,
                        id_token=str(id_tok),
                        audience=settings.voidauth_client_id,
                    )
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
                    "email_verified": user_data.get("email_verified") is True,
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
                    "email_verified": data.get("verified") is True,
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
                "email_verified": (
                    data.get("verified_email") is True or data.get("email_verified") is True
                ),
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
        email_verified: bool = False,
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
                if email and email_verified:
                    owner_stmt = select(User).where(User.email == email, User.id != user.id)
                    other_owner = (await db.execute(owner_stmt)).scalar_one_or_none()
                    if other_owner is None:
                        user.email = email
                if avatar_url:
                    user.avatar_url = avatar_url
                user.updated_at = now
                oauth_acc.provider_email = email
                oauth_acc.provider_username = username
                oauth_acc.updated_at = now
                await db.commit()
                await db.refresh(user)
                return user

        # Only auto-link accounts by email when the provider explicitly verified email ownership
        user: User | None = None
        if email and email_verified:
            email_stmt = select(User).where(User.email == email)
            user = (await db.execute(email_stmt)).scalar_one_or_none()

        if user is None:
            stored_email = email if (email and email_verified) else None
            user = User(
                email=stored_email,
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
    async def issue_tokens_for_user(
        db: AsyncSession,
        user: User,
        scopes: list[str] | None = None,
        client_id: str | None = None,
        token_class: str = "interactive",
    ) -> AuthTokenResponse:
        settings = get_settings()
        effective_scopes = list(scopes) if scopes is not None else list(DEFAULT_SCOPES)
        access_token = create_access_token(
            subject=user.id,
            scopes=effective_scopes,
            token_class=token_class,
            client_id=client_id,
        )
        refresh_token, jti, expires_at_ms = create_refresh_token(
            subject=user.id,
            token_class=token_class,
        )

        # DB-backed tracking of active JTI, bound scopes, and token class for rotation
        db_refresh = RefreshToken(
            user_id=user.id,
            jti=jti,
            scopes=effective_scopes,
            client_id=client_id,
            token_class=token_class,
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

        if stored_token is None or stored_token.user_id != user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token not recognized",
            )

        if stored_token.token_class == "oauth_code":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token is not a refresh token",
            )

        if stored_token.is_revoked:
            # Token reuse detected: invalidate all sessions and bump token_valid_after
            now = now_ms()
            revoke_all_stmt = select(RefreshToken).where(
                RefreshToken.user_id == user_id, RefreshToken.is_revoked.is_(False)
            )
            all_user_tokens = (await db.execute(revoke_all_stmt)).scalars().all()
            for tok in all_user_tokens:
                tok.is_revoked = True
                tok.revoked_at = now
            compromised_user = await db.get(User, user_id)
            if compromised_user is not None:
                compromised_user.token_valid_after = now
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

        # Single-use rotation: revoke used token, preserve original scope & token_class bounds
        stored_token.is_revoked = True
        stored_token.revoked_at = now_ms()

        bound_scopes = (
            list(stored_token.scopes) if stored_token.scopes is not None else list(DEFAULT_SCOPES)
        )
        bound_class = (
            "interactive" if stored_token.token_class == "interactive" else "oauth2_client"
        )
        return await AuthService.issue_tokens_for_user(
            db,
            user,
            scopes=bound_scopes,
            client_id=stored_token.client_id,
            token_class=bound_class,
        )

    @staticmethod
    async def revoke_refresh_token(db: AsyncSession, refresh_token: str) -> None:
        try:
            payload = decode_jwt_token(refresh_token)
        except jwt.PyJWTError:
            return
        jti = payload.get("jti")
        if not jti:
            return
        stmt = select(RefreshToken).where(RefreshToken.jti == str(jti))
        rt_row = (await db.execute(stmt)).scalar_one_or_none()
        if rt_row is not None and not rt_row.is_revoked:
            rt_row.is_revoked = True
            rt_row.revoked_at = now_ms()
            await db.commit()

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
        log_security_audit(
            "api_token_created",
            user_id=user_id,
            detail={"token_id": api_token.id, "token_prefix": prefix, "scopes": req.scopes},
        )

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
        log_security_audit(
            "api_token_revoked",
            user_id=user_id,
            detail={"token_id": token_id},
        )
        return True

    @staticmethod
    async def refresh_user_api_token(
        db: AsyncSession,
        user_id: str,
        token_id: str,
        expires_in_days: int | None = None,
        caller_scopes: list[str] | None = None,
        caller_is_jwt: bool = True,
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

        # C4: Prevent a narrow tokens:manage PAT from rotating a higher-privilege PAT (e.g. '*')
        if not caller_is_jwt and caller_scopes is not None and "*" not in caller_scopes:
            for s in token_row.scopes:
                if s not in caller_scopes:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=f"Cannot refresh token with scope '{s}' not held by caller token",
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
        log_security_audit(
            "api_token_refreshed",
            user_id=user_id,
            detail={"token_id": token_row.id, "token_prefix": prefix},
        )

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

    @staticmethod
    async def list_active_sessions(db: AsyncSession, user_id: str) -> list[SessionInfoSchema]:
        now = now_ms()
        stmt = (
            select(RefreshToken)
            .where(
                RefreshToken.user_id == user_id,
                RefreshToken.is_revoked.is_(False),
                RefreshToken.expires_at > now,
                RefreshToken.token_class != "oauth_code",
            )
            .order_by(RefreshToken.created_at.desc())
        )
        rows = (await db.execute(stmt)).scalars().all()
        return [SessionInfoSchema.model_validate(r) for r in rows]

    @staticmethod
    async def revoke_all_sessions(db: AsyncSession, user_id: str) -> int:
        now = now_ms()
        stmt = select(RefreshToken).where(
            RefreshToken.user_id == user_id,
            RefreshToken.is_revoked.is_(False),
        )
        tokens = (await db.execute(stmt)).scalars().all()
        for tok in tokens:
            tok.is_revoked = True
            tok.revoked_at = now
        user = await db.get(User, user_id)
        if user is not None:
            user.token_valid_after = now
        await db.commit()
        log_security_audit(
            "sessions_revoked_all",
            user_id=user_id,
            detail={"revoked_count": len(tokens)},
        )
        return len(tokens)

    @staticmethod
    async def list_linked_providers(db: AsyncSession, user_id: str) -> list[LinkedProviderSchema]:
        stmt = (
            select(OAuthAccount)
            .where(OAuthAccount.user_id == user_id)
            .order_by(OAuthAccount.created_at.asc())
        )
        rows = (await db.execute(stmt)).scalars().all()
        return [LinkedProviderSchema.model_validate(r) for r in rows]

    @staticmethod
    async def unlink_provider(db: AsyncSession, user_id: str, provider: str) -> None:
        stmt = select(OAuthAccount).where(OAuthAccount.user_id == user_id)
        accounts = (await db.execute(stmt)).scalars().all()
        target = next((a for a in accounts if a.provider == provider), None)
        if target is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"OAuth provider '{provider}' is not linked to this account",
            )
        if len(accounts) <= 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot unlink the last remaining sign-in provider",
            )
        await db.delete(target)
        await db.commit()
        log_security_audit(
            "oauth_provider_unlinked",
            user_id=user_id,
            detail={"provider": provider},
        )

    @staticmethod
    async def delete_user_account(db: AsyncSession, user_id: str) -> None:
        """GDPR full account deletion: remove all backing media objects and cascade DB records."""
        import asyncio
        import contextlib

        from src.api.deps import invalidate_api_token_cache
        from src.services.storage_service import get_storage_backend

        user = await db.get(User, user_id)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User account not found",
            )

        # Collect media storage keys (photos + audio) & PAT hashes before cascading DB deletion
        photo_keys = list(
            (
                await db.execute(
                    select(EntryPhotoModel.storage_key).where(EntryPhotoModel.user_id == user_id)
                )
            )
            .scalars()
            .all()
        )
        audio_keys = list(
            (
                await db.execute(
                    select(EntryAudioModel.storage_key).where(EntryAudioModel.user_id == user_id)
                )
            )
            .scalars()
            .all()
        )
        all_media_keys = photo_keys + audio_keys
        token_hashes = (
            (await db.execute(select(ApiToken.token_hash).where(ApiToken.user_id == user_id)))
            .scalars()
            .all()
        )

        await db.delete(user)
        await db.commit()

        for h in token_hashes:
            invalidate_api_token_cache(h)

        backend = get_storage_backend()
        for key in all_media_keys:
            with contextlib.suppress(Exception):
                await asyncio.to_thread(backend.delete_object, key)

        log_security_audit(
            "account_deleted",
            user_id=user_id,
            detail={"deleted_media_objects": len(all_media_keys)},
        )

    @staticmethod
    async def issue_oauth2_implicit_token(
        db: AsyncSession,
        user_id: str,
        client_id: str,
        granted_scopes: list[str],
    ) -> tuple[str, int]:
        settings = get_settings()
        ttl_seconds = max(60, int(settings.oauth2_implicit_token_ttl_seconds))
        now = now_ms()
        raw_pat, prefix, token_hash = generate_api_token()
        api_token = ApiToken(
            user_id=user_id,
            name=f"OAuth2 ({client_id[:32]})",
            token_prefix=prefix,
            token_hash=token_hash,
            scopes=granted_scopes,
            expires_at=now + (ttl_seconds * 1000),
            is_revoked=False,
            created_at=now,
        )
        db.add(api_token)
        await db.commit()
        log_security_audit(
            "oauth2_implicit_token_issued",
            user_id=user_id,
            detail={
                "client_id": client_id[:32],
                "scopes": granted_scopes,
                "expires_in": ttl_seconds,
            },
        )
        return raw_pat, ttl_seconds

    @staticmethod
    def normalize_device_user_code(raw_user_code: str) -> str:
        cleaned = re.sub(r"[^A-Za-z0-9]", "", raw_user_code.strip().upper())
        if len(cleaned) == 8:
            return f"{cleaned[:4]}-{cleaned[4:]}"
        return raw_user_code.strip().upper()

    @staticmethod
    async def create_device_authorization(
        db: AsyncSession,
        client_id: str,
        scopes: list[str],
        base_origin: str,
    ) -> dict[str, Any]:
        now = now_ms()
        expires_at = now + (_DEVICE_CODE_TTL_SECONDS * 1000)
        raw_device_code, device_code_hash = generate_device_code()

        user_code = ""
        for _ in range(10):
            candidate = generate_device_user_code()
            existing = (
                await db.execute(
                    select(OAuthDeviceCode.id).where(OAuthDeviceCode.user_code == candidate)
                )
            ).scalar_one_or_none()
            if existing is None:
                user_code = candidate
                break
        if not user_code:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Unable to allocate a unique device user code",
            )

        row = OAuthDeviceCode(
            device_code_hash=device_code_hash,
            user_code=user_code,
            client_id=client_id[:128],
            scopes=list(scopes),
            status="pending",
            user_id=None,
            expires_at=expires_at,
            interval=_DEVICE_CODE_INTERVAL_SECONDS,
            last_polled_at=None,
            created_at=now,
        )
        db.add(row)
        await db.commit()

        clean_origin = base_origin.rstrip("/")
        verification_uri = f"{clean_origin}/oauth2/device"
        verification_uri_complete = f"{verification_uri}?{urlencode({'user_code': user_code})}"
        return {
            "device_code": raw_device_code,
            "user_code": user_code,
            "verification_uri": verification_uri,
            "verification_uri_complete": verification_uri_complete,
            "expires_in": _DEVICE_CODE_TTL_SECONDS,
            "interval": _DEVICE_CODE_INTERVAL_SECONDS,
        }

    @staticmethod
    async def get_device_code_by_user_code(
        db: AsyncSession,
        user_code: str,
    ) -> OAuthDeviceCode | None:
        normalized = AuthService.normalize_device_user_code(user_code)
        if not normalized:
            return None
        stmt = select(OAuthDeviceCode).where(OAuthDeviceCode.user_code == normalized)
        return (await db.execute(stmt)).scalar_one_or_none()

    @staticmethod
    async def decide_device_authorization(
        db: AsyncSession,
        user_code: str,
        user_id: str,
        caller_has_scope: Callable[[str], bool],
        action: Literal["approve", "deny"],
    ) -> OAuthDeviceCode:
        row = await AuthService.get_device_code_by_user_code(db, user_code)
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Device authorization code not found",
            )
        if row.expires_at < now_ms():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Device authorization code has expired",
            )
        if row.status != "pending":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Device authorization code is already {row.status}",
            )

        if action == "deny":
            row.status = "denied"
            row.user_id = user_id
            await db.commit()
            await db.refresh(row)
            log_security_audit(
                "oauth2_device_denied",
                user_id=user_id,
                detail={"client_id": row.client_id[:32]},
            )
            return row

        granted_scopes = [s for s in row.scopes if caller_has_scope(s) and s != "*"]
        if not granted_scopes:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No permitted scopes were granted from the requested set.",
            )

        row.scopes = granted_scopes
        row.user_id = user_id
        row.status = "approved"
        await db.commit()
        await db.refresh(row)
        log_security_audit(
            "oauth2_device_approved",
            user_id=user_id,
            detail={"client_id": row.client_id[:32], "scopes": granted_scopes},
        )
        return row

    @staticmethod
    async def poll_device_token(
        db: AsyncSession,
        device_code: str,
        client_id: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        code_hash = hash_api_token(device_code)
        stmt = select(OAuthDeviceCode).where(OAuthDeviceCode.device_code_hash == code_hash)
        row = (await db.execute(stmt)).scalar_one_or_none()
        if row is None:
            return (
                status.HTTP_400_BAD_REQUEST,
                {"error": "invalid_grant", "error_description": "invalid device code"},
            )
        if client_id and row.client_id != client_id:
            return (
                status.HTTP_400_BAD_REQUEST,
                {
                    "error": "invalid_grant",
                    "error_description": "client_id does not match device code",
                },
            )

        now = now_ms()
        if row.status == "consumed":
            return (
                status.HTTP_400_BAD_REQUEST,
                {"error": "invalid_grant", "error_description": "access token already issued"},
            )
        if row.status == "denied":
            return (
                status.HTTP_400_BAD_REQUEST,
                {"error": "invalid_grant", "error_description": "user didn't grant access"},
            )
        if row.expires_at < now:
            return (
                status.HTTP_400_BAD_REQUEST,
                {"error": "expired_token", "error_description": "device code expired"},
            )
        if row.status == "pending":
            row.last_polled_at = now
            await db.commit()
            return (
                status.HTTP_400_BAD_REQUEST,
                {"error": "authorization_pending", "error_description": "authorization pending"},
            )

        if row.status == "approved" and row.user_id:
            # Atomic single-use transition prevents double-minting under concurrent polls
            consume_res = await db.execute(
                update(OAuthDeviceCode)
                .where(OAuthDeviceCode.id == row.id, OAuthDeviceCode.status == "approved")
                .values(status="consumed", last_polled_at=now)
            )
            if int(getattr(consume_res, "rowcount", 0) or 0) != 1:
                await db.rollback()
                return (
                    status.HTTP_400_BAD_REQUEST,
                    {"error": "invalid_grant", "error_description": "access token already issued"},
                )

            settings = get_settings()
            ttl_seconds = max(60, int(settings.oauth2_implicit_token_ttl_seconds))
            raw_pat, prefix, token_hash = generate_api_token()
            api_token = ApiToken(
                user_id=row.user_id,
                name=f"OAuth2 Device ({row.client_id[:32]})",
                token_prefix=prefix,
                token_hash=token_hash,
                scopes=list(row.scopes),
                expires_at=now + (ttl_seconds * 1000),
                is_revoked=False,
                created_at=now,
            )
            db.add(api_token)
            await db.commit()
            log_security_audit(
                "oauth2_device_token_issued",
                user_id=row.user_id,
                detail={
                    "client_id": row.client_id[:32],
                    "scopes": list(row.scopes),
                    "expires_in": ttl_seconds,
                },
            )
            return (
                status.HTTP_200_OK,
                {
                    "access_token": raw_pat,
                    "token_type": "bearer",
                    "expires_in": ttl_seconds,
                    "scope": " ".join(row.scopes),
                },
            )

        return (
            status.HTTP_400_BAD_REQUEST,
            {"error": "invalid_grant", "error_description": "invalid device code state"},
        )

    @staticmethod
    async def issue_oauth2_auth_code(
        db: AsyncSession,
        user_id: str,
        client_id: str,
        redirect_uri: str,
        granted_scopes: list[str],
        code_challenge: str | None = None,
        code_challenge_method: str | None = None,
    ) -> str:
        import time
        import uuid

        settings = get_settings()
        jti = uuid.uuid4().hex
        now = now_ms()
        now_sec = int(time.time())
        code_payload: dict[str, Any] = {
            "sub": user_id,
            "jti": jti,
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "type": "oauth_code",
            "scopes": granted_scopes,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "iat": now_sec,
            "exp": now_sec + 600,
        }
        if code_challenge:
            code_payload["code_challenge"] = code_challenge
            code_payload["code_challenge_method"] = code_challenge_method or "S256"

        encoded_code = jwt.encode(
            code_payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm
        )
        code_record = RefreshToken(
            user_id=user_id,
            jti=jti,
            scopes=granted_scopes,
            client_id=client_id[:128],
            token_class="oauth_code",
            expires_at=(now_sec + 600) * 1000,
            is_revoked=False,
            created_at=now,
        )
        db.add(code_record)
        await db.commit()
        return encoded_code

    @staticmethod
    async def exchange_oauth2_auth_code(
        db: AsyncSession,
        jti: str,
        user_id: str,
        expected_client: str,
        scopes: list[str],
    ) -> dict[str, Any]:
        stmt = select(RefreshToken).where(RefreshToken.jti == jti)
        stored_code = (await db.execute(stmt)).scalar_one_or_none()
        if (
            stored_code is None
            or stored_code.is_revoked
            or stored_code.expires_at < now_ms()
            or stored_code.token_class != "oauth_code"
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Authorization code has already been used or expired",
            )

        stored_code.is_revoked = True
        stored_code.revoked_at = now_ms()

        raw_pat, prefix, token_hash = generate_api_token()
        now = now_ms()
        api_token = ApiToken(
            user_id=user_id,
            name=f"OAuth2 Code ({expected_client[:32]})",
            token_prefix=prefix,
            token_hash=token_hash,
            scopes=scopes,
            expires_at=now + (365 * 86400 * 1000),
            is_revoked=False,
            created_at=now,
        )
        db.add(api_token)

        new_refresh, refresh_jti, refresh_exp_ms = create_refresh_token(
            subject=user_id,
            token_class="oauth2_client",
        )
        db_refresh = RefreshToken(
            user_id=user_id,
            jti=refresh_jti,
            scopes=scopes,
            client_id=expected_client[:128],
            token_class="oauth2_client",
            expires_at=refresh_exp_ms,
            is_revoked=False,
            created_at=now,
        )
        db.add(db_refresh)
        await db.commit()
        log_security_audit(
            "oauth2_code_exchanged",
            user_id=user_id,
            detail={"client_id": expected_client[:32], "scopes": scopes},
        )
        return {
            "access_token": raw_pat,
            "refresh_token": new_refresh,
            "expires_in": 31536000,
            "token_type": "bearer",
            "scope": " ".join(scopes),
        }

    @staticmethod
    async def revoke_oauth2_token(
        db: AsyncSession,
        raw_token: str,
        caller_user_id: str | None = None,
    ) -> None:
        from src.api.deps import invalidate_api_token_cache

        if raw_token.startswith(API_TOKEN_PREFIX):
            token_hash = hash_api_token(raw_token)
            stmt = select(ApiToken).where(ApiToken.token_hash == token_hash)
            token_row = (await db.execute(stmt)).scalar_one_or_none()
            if token_row is not None:
                if caller_user_id and caller_user_id != token_row.user_id:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Cannot revoke token belonging to another user",
                    )
                token_row.is_revoked = True
                await db.commit()
                invalidate_api_token_cache(token_hash)
                log_security_audit(
                    "oauth2_token_revoked",
                    user_id=token_row.user_id,
                    detail={"token_id": token_row.id},
                )
            return

        try:
            decoded = decode_jwt_token(raw_token)
            jti = decoded.get("jti")
            sub = decoded.get("sub")
            if caller_user_id and sub and caller_user_id != str(sub):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cannot revoke token belonging to another user",
                )
            if jti:
                stmt = select(RefreshToken).where(RefreshToken.jti == jti)
                rt_row = (await db.execute(stmt)).scalar_one_or_none()
                if rt_row is not None:
                    rt_row.is_revoked = True
                    rt_row.revoked_at = now_ms()
                    await db.commit()
        except (jwt.PyJWTError, ValueError):
            pass
