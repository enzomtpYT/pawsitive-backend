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
    if "heart_rate_samples" in inspector.get_table_names():
        cols = {c["name"] for c in inspector.get_columns("heart_rate_samples")}
        if "battery_percent" not in cols:
            sync_conn.execute(
                text("ALTER TABLE heart_rate_samples ADD COLUMN battery_percent INTEGER")
            )


async def init_db() -> None:
    """Initialize all tables and run lightweight schema migrations on startup."""
    import src.models  # noqa: F401 - ensure all models are registered on Base.metadata

    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(_ensure_column_migrations)
