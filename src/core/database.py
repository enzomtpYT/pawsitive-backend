from collections.abc import AsyncGenerator
from typing import Any, ClassVar

from sqlalchemy import JSON, inspect, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from src.core.config import get_settings

# Dialect-aware JSONB column type: uses native binary JSONB on PostgreSQL
# and transparently falls back to standard JSON on SQLite during unit tests.
JSONVariant = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    type_annotation_map: ClassVar[dict[Any, Any]] = {
        dict[str, Any]: JSONVariant,
        list[Any]: JSONVariant,
    }


_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_engine() -> AsyncEngine:
    global _engine
    if _engine is None:
        settings = get_settings()
        connect_args: dict[str, Any] = {}
        engine_kwargs: dict[str, Any] = {
            "echo": False,
            "future": True,
        }
        if settings.database_url.startswith("sqlite"):
            connect_args["check_same_thread"] = False
        else:
            engine_kwargs["pool_size"] = settings.db_pool_size
            engine_kwargs["max_overflow"] = settings.db_max_overflow
            engine_kwargs["pool_recycle"] = settings.db_pool_recycle
            engine_kwargs["pool_pre_ping"] = True

        engine_kwargs["connect_args"] = connect_args
        _engine = create_async_engine(settings.database_url, **engine_kwargs)
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(
            bind=get_engine(),
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _session_factory


async def dispose_engine() -> None:
    """Cleanly close and dispose database engine on shutdown."""
    global _engine, _session_factory
    if _engine is not None:
        await _engine.dispose()
        _engine = None
        _session_factory = None


def override_database(
    engine: AsyncEngine, session_factory: async_sessionmaker[AsyncSession]
) -> None:
    """Used by test fixtures to bind an isolated in-memory or temp SQLite database."""
    global _engine, _session_factory
    _engine = engine
    _session_factory = session_factory


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    factory = get_session_factory()
    async with factory() as session:
        yield session


def _ensure_column_migrations(sync_conn: Connection) -> None:
    inspector = inspect(sync_conn)
    tables = set(inspector.get_table_names())
    is_pg = sync_conn.dialect.name == "postgresql"

    if "heart_rate_samples" in tables:
        cols = {c["name"] for c in inspector.get_columns("heart_rate_samples")}
        if "battery_percent" not in cols:
            sync_conn.execute(
                text("ALTER TABLE heart_rate_samples ADD COLUMN battery_percent INTEGER")
            )
        if "rr_intervals_ms" not in cols:
            col_type = "JSONB" if is_pg else "JSON"
            sync_conn.execute(
                text(f"ALTER TABLE heart_rate_samples ADD COLUMN rr_intervals_ms {col_type}")
            )
        if "hrv_rmssd" not in cols:
            sync_conn.execute(text("ALTER TABLE heart_rate_samples ADD COLUMN hrv_rmssd FLOAT"))

    if "heart_rate_daily_rollups" in tables:
        cols = {c["name"] for c in inspector.get_columns("heart_rate_daily_rollups")}
        if "hrv_sum" not in cols:
            sync_conn.execute(
                text(
                    "ALTER TABLE heart_rate_daily_rollups "
                    "ADD COLUMN hrv_sum FLOAT NOT NULL DEFAULT 0"
                )
            )
        if "hrv_sample_count" not in cols:
            sync_conn.execute(
                text(
                    "ALTER TABLE heart_rate_daily_rollups "
                    "ADD COLUMN hrv_sample_count INTEGER NOT NULL DEFAULT 0"
                )
            )
        if "avg_hrv_rmssd" not in cols:
            sync_conn.execute(
                text("ALTER TABLE heart_rate_daily_rollups ADD COLUMN avg_hrv_rmssd FLOAT")
            )

    if "day_entries" in tables:
        cols = {c["name"] for c in inspector.get_columns("day_entries")}
        json_type = "JSONB" if is_pg else "JSON"
        if "score_timestamps" not in cols:
            sync_conn.execute(
                text(
                    f"ALTER TABLE day_entries ADD COLUMN score_timestamps {json_type} "
                    "NOT NULL DEFAULT '[]'"
                )
            )
        if "audio_notes" not in cols:
            sync_conn.execute(
                text(
                    f"ALTER TABLE day_entries ADD COLUMN audio_notes {json_type} "
                    "NOT NULL DEFAULT '[]'"
                )
            )
        if "health_metrics" not in cols:
            sync_conn.execute(
                text(
                    f"ALTER TABLE day_entries ADD COLUMN health_metrics {json_type} "
                    "NOT NULL DEFAULT '{}'"
                )
            )

    if "categories" in tables:
        cols = {c["name"] for c in inspector.get_columns("categories")}
        if "goal_value" not in cols:
            sync_conn.execute(text("ALTER TABLE categories ADD COLUMN goal_value FLOAT"))
        if "goal_period" not in cols:
            sync_conn.execute(text("ALTER TABLE categories ADD COLUMN goal_period VARCHAR(16)"))

    if "reminders" in tables:
        cols = {c["name"] for c in inspector.get_columns("reminders")}
        json_type = "JSONB" if is_pg else "JSON"
        if "days" not in cols:
            sync_conn.execute(
                text(
                    f"ALTER TABLE reminders ADD COLUMN days {json_type} "
                    "NOT NULL DEFAULT '[1, 2, 3, 4, 5, 6, 7]'"
                )
            )
        if "skip_if_logged" not in cols:
            bool_default = "FALSE" if is_pg else "0"
            sync_conn.execute(
                text(
                    "ALTER TABLE reminders "
                    f"ADD COLUMN skip_if_logged BOOLEAN NOT NULL DEFAULT {bool_default}"
                )
            )

    if "users" in tables:
        cols = {c["name"] for c in inspector.get_columns("users")}
        if "token_valid_after" not in cols:
            sync_conn.execute(
                text("ALTER TABLE users ADD COLUMN token_valid_after BIGINT NOT NULL DEFAULT 0")
            )

    if "refresh_tokens" in tables:
        cols = {c["name"] for c in inspector.get_columns("refresh_tokens")}
        if "scopes" not in cols:
            col_type = "JSONB" if is_pg else "JSON"
            sync_conn.execute(text(f"ALTER TABLE refresh_tokens ADD COLUMN scopes {col_type}"))
        if "client_id" not in cols:
            sync_conn.execute(text("ALTER TABLE refresh_tokens ADD COLUMN client_id VARCHAR(128)"))
        if "token_class" not in cols:
            sync_conn.execute(
                text(
                    "ALTER TABLE refresh_tokens ADD COLUMN token_class VARCHAR(32) "
                    "NOT NULL DEFAULT 'interactive'"
                )
            )

    if "telemetry_widgets" in tables:
        cols = {c["name"] for c in inspector.get_columns("telemetry_widgets")}
        if "share_token" not in cols:
            sync_conn.execute(
                text("ALTER TABLE telemetry_widgets ADD COLUMN share_token VARCHAR(128)")
            )

    if "oauth_device_codes" in tables:
        cols = {c["name"] for c in inspector.get_columns("oauth_device_codes")}
        if "last_polled_at" not in cols:
            sync_conn.execute(
                text("ALTER TABLE oauth_device_codes ADD COLUMN last_polled_at BIGINT")
            )
        if "interval" not in cols:
            sync_conn.execute(
                text(
                    "ALTER TABLE oauth_device_codes ADD COLUMN interval INTEGER NOT NULL DEFAULT 5"
                )
            )

    # Idempotent column-type & index optimizations on PostgreSQL upgrades
    if is_pg:
        for tbl, col in (
            ("categories", "name"),
            ("custom_tags", "name"),
            ("reminders", "message"),
            ("custom_palettes", "name"),
        ):
            if tbl in tables:
                sync_conn.execute(text(f"ALTER TABLE {tbl} ALTER COLUMN {col} TYPE TEXT"))

        if "users" in tables:
            sync_conn.execute(text("DROP INDEX IF EXISTS ix_users_email"))
        if "api_tokens" in tables:
            sync_conn.execute(text("DROP INDEX IF EXISTS ix_api_tokens_token_hash"))
        if "refresh_tokens" in tables:
            sync_conn.execute(text("DROP INDEX IF EXISTS ix_refresh_tokens_jti"))
            sync_conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_refresh_tokens_expires_at "
                    "ON refresh_tokens (expires_at)"
                )
            )

        if "heart_rate_samples" in tables:
            sync_conn.execute(text("DROP INDEX IF EXISTS ix_heart_rate_samples_user_id"))
            sync_conn.execute(text("DROP INDEX IF EXISTS ix_heart_rate_samples_measured_at"))
            sync_conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_heart_rate_samples_user_bpm_measured "
                    "ON heart_rate_samples (user_id, measured_at DESC) "
                    "WHERE bpm > 0"
                )
            )
            sync_conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_heart_rate_samples_user_battery_measured "
                    "ON heart_rate_samples (user_id, measured_at DESC) "
                    "WHERE battery_percent IS NOT NULL"
                )
            )
        if "day_entries" in tables:
            sync_conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_day_entries_user_active "
                    "ON day_entries (user_id) WHERE is_deleted = false"
                )
            )


async def init_db() -> None:
    """Initialize all tables and run lightweight schema migrations on startup."""
    import src.models  # noqa: F401 - ensure all models are registered on Base.metadata

    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(_ensure_column_migrations)
