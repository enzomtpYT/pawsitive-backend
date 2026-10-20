from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import AuthContext, get_auth_context, require_token_minting_permission
from src.core.database import get_db
from src.models.user import User
from src.schemas.auth import (
    ApiTokenCreatedResponse,
    ApiTokenCreateRequest,
    ApiTokenInfoSchema,
    ApiTokenRefreshRequest,
    AuthTokenResponse,
    OAuthAuthorizeResponse,
    OAuthCallbackRequest,
    OAuthProvider,
    TokenRefreshRequest,
    UserProfileSchema,
)
from src.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["Authentication & OAuth2"])


@router.get("/oauth/{provider}/authorize", response_model=OAuthAuthorizeResponse)
async def oauth_authorize(
    provider: OAuthProvider,
    redirect_uri: str | None = Query(default=None),
    code_challenge: str | None = Query(default=None),
    code_challenge_method: str | None = Query(default=None),
) -> OAuthAuthorizeResponse:
    """Build the OAuth2 / OIDC authorization URL for VoidAuth, Discord, or Google."""
    return AuthService.build_oauth_authorize_url(
        provider=provider,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )


@router.post("/oauth/{provider}/callback", response_model=AuthTokenResponse)
async def oauth_callback(
    provider: OAuthProvider,
    payload: OAuthCallbackRequest,
    db: AsyncSession = Depends(get_db),
) -> AuthTokenResponse:
    """Exchange OAuth2 / OIDC authorization code for JWT access + refresh tokens."""
    return await AuthService.exchange_oauth_code(
        db=db,
        provider=provider,
        code=payload.code,
        redirect_uri=payload.redirect_uri,
        code_verifier=payload.code_verifier,
    )


@router.post("/refresh", response_model=AuthTokenResponse)
async def refresh_access_token(
    payload: TokenRefreshRequest,
    db: AsyncSession = Depends(get_db),
) -> AuthTokenResponse:
    """Rotate single-use refresh token and issue a fresh access + refresh token pair."""
    return await AuthService.refresh_user_tokens(db=db, refresh_token=payload.refresh_token)


@router.get("/me", response_model=UserProfileSchema)
async def get_current_user_profile(
    auth: AuthContext = Depends(get_auth_context),
    db: AsyncSession = Depends(get_db),
) -> UserProfileSchema:
    """Return the authenticated user's profile."""
    user = await db.get(User, auth.user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return UserProfileSchema.model_validate(user)


@router.post(
    "/tokens",
    response_model=ApiTokenCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_api_token(
    payload: ApiTokenCreateRequest,
    auth: AuthContext = Depends(require_token_minting_permission),
    db: AsyncSession = Depends(get_db),
) -> ApiTokenCreatedResponse:
    """Create a new Scoped Personal Access Token (for Pawsitive sync or wearable widgets)."""
    return await AuthService.create_user_api_token(
        db=db,
        user_id=auth.user_id,
        req=payload,
        caller_scopes=auth.scopes,
        caller_is_jwt=(auth.auth_method == "jwt"),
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
    payload: ApiTokenRefreshRequest | None = None,
    auth: AuthContext = Depends(require_token_minting_permission),
    db: AsyncSession = Depends(get_db),
) -> ApiTokenCreatedResponse:
    """Refresh an API token: rolls secret token string and extends expiration."""
    expires_in_days = payload.expires_in_days if payload else None
    return await AuthService.refresh_user_api_token(
        db=db,
        user_id=auth.user_id,
        token_id=token_id,
        expires_in_days=expires_in_days,
    )
