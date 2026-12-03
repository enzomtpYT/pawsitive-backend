from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from src.core.security import DEFAULT_SCOPES

OAuthProvider = Literal["discord", "google", "voidauth"]


class OAuthAuthorizeResponse(BaseModel):
    provider: OAuthProvider
    authorization_url: str
    state: str


class OAuthCallbackRequest(BaseModel):
    code: str
    redirect_uri: str | None = None
    code_verifier: str | None = None
    state: str | None = None


class TokenRefreshRequest(BaseModel):
    refresh_token: str | None = None


class LogoutRequest(BaseModel):
    refresh_token: str | None = None


class UserProfileSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str | None = None
    username: str
    avatar_url: str | None = None
    created_at: int
    updated_at: int


class AuthTokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "Bearer"
    expires_in: int
    user: UserProfileSchema


class ApiTokenCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    scopes: list[str] = Field(default_factory=lambda: list(DEFAULT_SCOPES))
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)


class ApiTokenRefreshRequest(BaseModel):
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)


class ApiTokenInfoSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    token_prefix: str
    scopes: list[str]
    last_used_at: int | None = None
    expires_at: int | None = None
    is_revoked: bool
    created_at: int


class ApiTokenCreatedResponse(ApiTokenInfoSchema):
    """Returned only once upon creation; contains the raw secret token."""

    raw_token: str


class SessionInfoSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    jti: str
    client_id: str | None = None
    token_class: str = "interactive"
    scopes: list[str] | None = None
    created_at: int
    expires_at: int


class SessionListResponse(BaseModel):
    sessions: list[SessionInfoSchema] = Field(default_factory=list)


class RevokeAllSessionsResponse(BaseModel):
    status: str = "ok"
    revoked_count: int


class LinkedProviderSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    provider: str
    provider_email: str | None = None
    provider_username: str | None = None
    created_at: int
    updated_at: int


class LinkedProvidersResponse(BaseModel):
    providers: list[LinkedProviderSchema] = Field(default_factory=list)
