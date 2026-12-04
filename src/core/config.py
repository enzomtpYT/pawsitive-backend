from functools import lru_cache
from typing import Literal

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_name: str = "Pawsitive Backend"
    app_version: str = "1.3.0"
    protocol_version: int = 1
    min_client_version: str = "1.0.0"
    environment: Literal["development", "production", "testing"] = "development"
    cors_origins: list[str] = [
        "http://localhost:5173",
        "http://localhost:8080",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:8080",
    ]
    static_dir: str = "/app/static"
    relay_bridge_host: str = ""
    relay_bridge_key: str = ""
    allow_mock_auth: bool = False
    oauth_allowed_redirect_hosts: list[str] = ["localhost", "127.0.0.1"]

    # Database (PostgreSQL in Docker/prod, SQLite async fallback for local dev/tests)
    database_url: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/pawsitive"
    db_pool_size: int = 20
    db_max_overflow: int = 10
    db_pool_recycle: int = 1800

    # Security & JWT
    jwt_secret_key: str = "change-me-in-production-to-a-64-char-random-secret-key"
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = "pawsitive-backend"
    jwt_audience: str = "pawsitive-api"
    access_token_expire_minutes: int = 30  # 30 minutes (web uses auto-refresh cookie)
    refresh_token_expire_days: int = 30
    oauth2_implicit_token_ttl_seconds: int = 31536000  # 1 year default for OAuth2 telemetry tokens

    @model_validator(mode="after")
    def validate_production_security(self) -> "Settings":
        if self.environment == "production":
            if self.allow_mock_auth:
                raise ValueError(
                    "CRITICAL SECURITY: ALLOW_MOCK_AUTH cannot be enabled in production."
                )

            default_secret = "change-me-in-production-to-a-64-char-random-secret-key"
            placeholder_secret = "replace-with-a-secure-random-64-character-hex-string"
            if (
                self.jwt_secret_key in (default_secret, placeholder_secret)
                or self.jwt_secret_key.startswith("dev-secret-key")
                or len(self.jwt_secret_key) < 32
            ):
                raise ValueError(
                    "CRITICAL SECURITY: In production, JWT_SECRET_KEY must be configured with a "
                    "secure random string of at least 32 characters."
                )

            if self.database_url.startswith("postgresql") and (
                ":postgres@" in self.database_url
                or "postgres:postgres@" in self.database_url
                or ":change-me@" in self.database_url
            ):
                raise ValueError(
                    "CRITICAL SECURITY: In production, PostgreSQL must not use default password "
                    "'postgres'."
                )

            if self.storage_backend == "s3" and (
                self.s3_access_key in ("", "minioadmin") or self.s3_secret_key in ("", "minioadmin")
            ):
                raise ValueError(
                    "CRITICAL SECURITY: In production with S3 storage, S3_ACCESS_KEY and "
                    "S3_SECRET_KEY must not use default 'minioadmin' credentials."
                )
        return self

    # OAuth2 Providers
    discord_client_id: str = ""
    discord_client_secret: str = ""
    discord_redirect_uri: str = "http://localhost:8000/api/v1/auth/oauth/discord/callback"

    google_client_id: str = ""
    google_client_secret: str = ""
    google_redirect_uri: str = "http://localhost:8000/api/v1/auth/oauth/google/callback"

    voidauth_base_url: str = "https://auth.example.com"
    voidauth_client_id: str = ""
    voidauth_client_secret: str = ""
    voidauth_redirect_uri: str = "http://localhost:5173/auth/callback"

    # Photo & Media Storage ("local" or "s3")
    storage_backend: Literal["local", "s3"] = "local"
    local_storage_path: str = "./data/media"
    max_upload_size_bytes: int = 10 * 1024 * 1024  # 10 MB per image
    max_audio_upload_size_bytes: int = 15 * 1024 * 1024  # 15 MB per voice memo
    max_backup_size_bytes: int = 25 * 1024 * 1024  # 25 MB per JSON backup

    # S3 / MinIO / Cloudflare R2 Configuration
    s3_endpoint_url: str | None = "http://localhost:9000"
    s3_access_key: str = "minioadmin"
    s3_secret_key: str = "minioadmin"
    s3_bucket_name: str = "pawsitive-media"
    s3_region: str = "us-east-1"


@lru_cache
def get_settings() -> Settings:
    return Settings()
