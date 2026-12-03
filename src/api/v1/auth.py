from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import (
    ACCESS_COOKIE_NAME,
    REFRESH_COOKIE_NAME,
    AuthContext,
    require_scope,
    require_token_minting_permission,
)
from src.core.config import get_settings
from src.core.database import get_db
from src.models.user import User
from src.schemas.auth import (
    ApiTokenCreatedResponse,
    ApiTokenCreateRequest,
    ApiTokenInfoSchema,
    ApiTokenRefreshRequest,
    AuthTokenResponse,
    LinkedProvidersResponse,
    LogoutRequest,
    OAuthAuthorizeResponse,
    OAuthCallbackRequest,
    OAuthProvider,
    RevokeAllSessionsResponse,
    SessionListResponse,
    TokenRefreshRequest,
    UserProfileSchema,
)
from src.services.auth_service import AuthService
from src.services.rate_limit_service import rate_limit_ip

router = APIRouter(prefix="/auth", tags=["Authentication & OAuth2"])


def _is_secure_request(request: Request) -> bool:
    settings = get_settings()
    return (
        settings.environment == "production"
        or request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").lower() == "https"
    )


def _set_auth_cookies(
    response: Response,
    request: Request,
    tokens: AuthTokenResponse,
) -> None:
    settings = get_settings()
    secure = _is_secure_request(request)
    response.set_cookie(
        key=ACCESS_COOKIE_NAME,
        value=tokens.access_token,
        max_age=tokens.expires_in,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=tokens.refresh_token,
        max_age=settings.refresh_token_expire_days * 86400,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/api/v1/auth",
    )


def _clear_auth_cookies(response: Response, request: Request) -> None:
    secure = _is_secure_request(request)
    response.delete_cookie(
        key=ACCESS_COOKIE_NAME,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/api/v1/auth",
    )


@router.get("/oauth/{provider}/authorize", response_model=OAuthAuthorizeResponse)
async def oauth_authorize(
    provider: OAuthProvider,
    response: Response,
    redirect_uri: str | None = Query(default=None),
    code_challenge: str | None = Query(default=None),
    code_challenge_method: str | None = Query(default=None),
) -> OAuthAuthorizeResponse:
    """Build the OAuth2 / OIDC authorization URL for VoidAuth, Discord, or Google."""
    response.headers["Cache-Control"] = "no-store"
    return AuthService.build_oauth_authorize_url(
        provider=provider,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )


@router.post(
    "/oauth/{provider}/callback",
    response_model=AuthTokenResponse,
    dependencies=[Depends(rate_limit_ip("auth_oauth_cb", limit=60, window_seconds=60))],
)
async def oauth_callback(
    provider: OAuthProvider,
    payload: OAuthCallbackRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> AuthTokenResponse:
    """Exchange OAuth2 / OIDC authorization code for JWT access + refresh tokens & cookies."""
    tokens = await AuthService.exchange_oauth_code(
        db=db,
        provider=provider,
        code=payload.code,
        redirect_uri=payload.redirect_uri,
        code_verifier=payload.code_verifier,
        state=payload.state,
    )
    _set_auth_cookies(response, request, tokens)
    response.headers["Cache-Control"] = "no-store"
    return tokens


@router.post(
    "/refresh",
    response_model=AuthTokenResponse,
    dependencies=[Depends(rate_limit_ip("auth_refresh", limit=60, window_seconds=60))],
)
async def refresh_access_token(
    request: Request,
    response: Response,
    payload: TokenRefreshRequest | None = Body(default=None),
    db: AsyncSession = Depends(get_db),
) -> AuthTokenResponse:
    """Rotate single-use refresh token (body or HttpOnly cookie) and issue fresh tokens."""
    raw_refresh = (payload.refresh_token if payload else None) or request.cookies.get(
        REFRESH_COOKIE_NAME
    )
    if not raw_refresh:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing refresh token",
        )
    tokens = await AuthService.refresh_user_tokens(db=db, refresh_token=raw_refresh)
    _set_auth_cookies(response, request, tokens)
    response.headers["Cache-Control"] = "no-store"
    return tokens


@router.post("/logout", response_model=dict[str, str])
async def logout_session(
    request: Request,
    response: Response,
    payload: LogoutRequest | None = Body(default=None),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """Revoke refresh token (if supplied via body or cookie) and clear HttpOnly auth cookies."""
    raw_refresh = (payload.refresh_token if payload else None) or request.cookies.get(
        REFRESH_COOKIE_NAME
    )
    if raw_refresh:
        await AuthService.revoke_refresh_token(db=db, refresh_token=raw_refresh)
    _clear_auth_cookies(response, request)
    response.headers["Cache-Control"] = "no-store"
    return {"status": "ok"}


@router.get("/sessions", response_model=SessionListResponse)
async def list_user_sessions(
    auth: AuthContext = Depends(require_token_minting_permission),
    db: AsyncSession = Depends(get_db),
) -> SessionListResponse:
    """List active refresh-token sessions for the authenticated user."""
    sessions = await AuthService.list_active_sessions(db=db, user_id=auth.user_id)
    return SessionListResponse(sessions=sessions)


@router.post("/sessions/revoke-all", response_model=RevokeAllSessionsResponse)
async def revoke_all_user_sessions(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(require_token_minting_permission),
    db: AsyncSession = Depends(get_db),
) -> RevokeAllSessionsResponse:
    """Revoke every active session, bump token_valid_after, and clear auth cookies."""
    if not auth.is_interactive_jwt and "*" not in auth.scopes:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Revoking all sessions requires an interactive session or admin scope",
        )
    count = await AuthService.revoke_all_sessions(db=db, user_id=auth.user_id)
    _clear_auth_cookies(response, request)
    response.headers["Cache-Control"] = "no-store"
    return RevokeAllSessionsResponse(status="ok", revoked_count=count)


@router.get("/providers", response_model=LinkedProvidersResponse)
async def list_oauth_providers(
    auth: AuthContext = Depends(require_scope("profile:read")),
    db: AsyncSession = Depends(get_db),
) -> LinkedProvidersResponse:
    """List OAuth2 / OIDC identity providers linked to the current user."""
    providers = await AuthService.list_linked_providers(db=db, user_id=auth.user_id)
    return LinkedProvidersResponse(providers=providers)


@router.delete("/providers/{provider}", response_model=dict[str, str])
async def unlink_oauth_provider(
    provider: OAuthProvider,
    auth: AuthContext = Depends(require_token_minting_permission),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """Unlink an OAuth provider (refuses to unlink the last remaining sign-in provider)."""
    if not auth.is_interactive_jwt:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unlinking an OAuth provider requires an interactive login session",
        )
    await AuthService.unlink_provider(db=db, user_id=auth.user_id, provider=provider)
    return {"status": "unlinked", "provider": provider}


@router.get("/me", response_model=UserProfileSchema)
async def get_current_user_profile(
    auth: AuthContext = Depends(require_scope("profile:read")),
    db: AsyncSession = Depends(get_db),
) -> UserProfileSchema:
    """Return the authenticated user's profile."""
    user = await db.get(User, auth.user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return UserProfileSchema.model_validate(user)


@router.delete("/me", response_model=dict[str, str])
async def delete_current_user_account(
    request: Request,
    response: Response,
    confirm: bool = Query(default=False),
    auth: AuthContext = Depends(require_token_minting_permission),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """GDPR account deletion: permanently delete user, cascaded DB rows, and backing media."""
    if not auth.is_interactive_jwt:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account deletion requires an interactive login session",
        )
    if not confirm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Pass confirm=true to permanently delete your account",
        )
    await AuthService.delete_user_account(db=db, user_id=auth.user_id)
    _clear_auth_cookies(response, request)
    response.headers["Cache-Control"] = "no-store"
    return {"status": "deleted"}


@router.post(
    "/tokens",
    response_model=ApiTokenCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_api_token(
    payload: ApiTokenCreateRequest,
    response: Response,
    auth: AuthContext = Depends(require_token_minting_permission),
    db: AsyncSession = Depends(get_db),
) -> ApiTokenCreatedResponse:
    """Create a new Scoped Personal Access Token (for Pawsitive sync or wearable widgets)."""
    response.headers["Cache-Control"] = "no-store"
    return await AuthService.create_user_api_token(
        db=db,
        user_id=auth.user_id,
        req=payload,
        caller_scopes=auth.scopes,
        caller_is_jwt=auth.is_interactive_jwt,
    )


@router.get("/tokens", response_model=list[ApiTokenInfoSchema])
async def list_api_tokens(
    auth: AuthContext = Depends(require_token_minting_permission),
    db: AsyncSession = Depends(get_db),
) -> list[ApiTokenInfoSchema]:
    """List all Personal Access Tokens belonging to the current user."""
    return await AuthService.list_user_api_tokens(db=db, user_id=auth.user_id)


@router.delete("/tokens/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_api_token(
    token_id: str,
    auth: AuthContext = Depends(require_token_minting_permission),
    db: AsyncSession = Depends(get_db),
) -> None:
    """Revoke and permanently delete a Personal Access Token by ID."""
    revoked = await AuthService.revoke_user_api_token(
        db=db, user_id=auth.user_id, token_id=token_id
    )
    if not revoked:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API token not found")


@router.post(
    "/tokens/{token_id}/refresh",
    response_model=ApiTokenCreatedResponse,
)
async def refresh_api_token(
    token_id: str,
    response: Response,
    payload: ApiTokenRefreshRequest | None = None,
    auth: AuthContext = Depends(require_token_minting_permission),
    db: AsyncSession = Depends(get_db),
) -> ApiTokenCreatedResponse:
    """Refresh an API token: rolls secret token string and extends expiration."""
    response.headers["Cache-Control"] = "no-store"
    expires_in_days = payload.expires_in_days if payload else None
    return await AuthService.refresh_user_api_token(
        db=db,
        user_id=auth.user_id,
        token_id=token_id,
        expires_in_days=expires_in_days,
        caller_scopes=auth.scopes,
        caller_is_jwt=auth.is_interactive_jwt,
    )
