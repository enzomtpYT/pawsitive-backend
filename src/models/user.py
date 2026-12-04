import uuid
from typing import Any

from sqlalchemy import BigInteger, Boolean, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from src.core.database import Base, JSONVariant
from src.core.security import DEFAULT_SCOPES, now_ms


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    email: Mapped[str | None] = mapped_column(String(255), unique=True, nullable=True)
    username: Mapped[str] = mapped_column(String(128), nullable=False)
    avatar_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    token_valid_after: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)


class OAuthAccount(Base):
    __tablename__ = "oauth_accounts"
    __table_args__ = (
        UniqueConstraint("provider", "provider_user_id", name="uq_oauth_provider_user"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False)  # e.g. "discord", "google"
    provider_user_id: Mapped[str] = mapped_column(String(128), nullable=False)
    provider_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    provider_username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)


class ApiToken(Base):
    """Scoped Personal Access Tokens for Pawsitive sync and wearable stream integrations."""

    __tablename__ = "api_tokens"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    token_prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    scopes: Mapped[list[str]] = mapped_column(
        JSONVariant, default=lambda: list(DEFAULT_SCOPES), nullable=False
    )
    last_used_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    expires_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)


class RefreshToken(Base):
    """DB-backed tracking of active refresh tokens with JTI for rotation and revocation."""

    __tablename__ = "refresh_tokens"
    __table_args__ = (
        Index("ix_refresh_tokens_user_id", "user_id"),
        Index("ix_refresh_tokens_expires_at", "expires_at"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    jti: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    scopes: Mapped[list[str] | None] = mapped_column(JSONVariant, nullable=True)
    client_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    token_class: Mapped[str] = mapped_column(String(32), default="interactive", nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)


class UserSettings(Base):
    """Synchronized user preferences (theme mode, AMOLED dark, active mood palette, etc.)."""

    __tablename__ = "user_settings"
    __table_args__ = (Index("ix_user_settings_synced_at", "synced_at"),)

    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    theme_mode: Mapped[str] = mapped_column(String(32), default="system", nullable=False)
    is_amoled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    active_palette_id: Mapped[str] = mapped_column(String(64), default="classic", nullable=False)
    biometric_lock_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    extra_prefs: Mapped[dict[str, Any]] = mapped_column(JSONVariant, default=dict, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    synced_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)


class OAuthDeviceCode(Base):
    """DB-backed RFC 8628 OAuth2 Device Authorization Grant state."""

    __tablename__ = "oauth_device_codes"
    __table_args__ = (
        Index("ix_oauth_device_codes_user_code", "user_code"),
        Index("ix_oauth_device_codes_expires_at", "expires_at"),
        Index("ix_oauth_device_codes_user_id", "user_id"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    device_code_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    user_code: Mapped[str] = mapped_column(String(16), unique=True, nullable=False)
    client_id: Mapped[str] = mapped_column(String(128), nullable=False)
    scopes: Mapped[list[str]] = mapped_column(JSONVariant, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    user_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    interval: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    last_polled_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
