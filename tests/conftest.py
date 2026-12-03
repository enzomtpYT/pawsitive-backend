import os

os.environ["ENVIRONMENT"] = "testing"
os.environ["ALLOW_MOCK_AUTH"] = "true"

from collections.abc import AsyncGenerator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import StaticPool
from src.api.deps import invalidate_api_token_cache
from src.core.database import Base, override_database
from src.main import app
from src.services.heart_rate_service import HeartRateService
from src.services.storage_service import LocalStorageBackend, override_storage_backend


@pytest.fixture(autouse=True)
async def setup_test_environment(tmp_path: Path) -> AsyncGenerator[None, None]:
    """Bind an isolated in-memory SQLite database and temporary media directory per test."""
    invalidate_api_token_cache()
    HeartRateService._latest_samples.clear()
    HeartRateService._latest_battery.clear()
    HeartRateService._ingestion_pauses.clear()
    HeartRateService._bridge_states.clear()
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    override_database(engine, session_factory)
    override_storage_backend(LocalStorageBackend(tmp_path / "media"))

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    yield

    await engine.dispose()


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def auth_headers(client: TestClient) -> dict[str, str]:
    """Authenticate a test user via Discord OAuth2 mock callback and return Bearer JWT header."""
    res = client.post(
        "/api/v1/auth/oauth/discord/callback",
        json={"code": "mock_code_alice"},
    )
    assert res.status_code == 200
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def second_user_headers(client: TestClient) -> dict[str, str]:
    """Authenticate a second isolated user ('bob') for multi-tenant isolation tests."""
    res = client.post(
        "/api/v1/auth/oauth/google/callback",
        json={"code": "mock_code_bob"},
    )
    assert res.status_code == 200
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
