"""Sprint 2 operational maturity, telemetry scale, OBS v2, account & janitor test suite."""

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from src.core.database import get_session_factory
from src.core.security import now_ms
from src.models.entry import DayEntryModel, EntryPhotoModel
from src.models.heart_rate import HeartRateSampleModel, RateLimitEventModel, WatchPairCodeModel
from src.models.user import RefreshToken
from src.services.auth_service import AuthService
from src.services.heart_rate_service import HeartRateService
from src.services.janitor_service import JanitorService
from starlette.websockets import WebSocketDisconnect


def test_batch_telemetry_ingest_rollups_and_intraday_buckets(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    base_ms = (now_ms() // 300_000) * 300_000 - 300_000  # aligned 5m bucket
    res = client.post(
        "/api/v1/data/batch",
        headers=auth_headers,
        json={
            "samples": [
                {"measured_at": base_ms + 1_000, "data": {"heart_rate": 70, "battery": 90}},
                {"measured_at": base_ms + 30_000, "heart_rate": 90, "battery_percent": 89},
                {"measured_at": base_ms + 310_000, "bpm": 120},
                # Out-of-range BPM -> counted in rejected
                {"measured_at": base_ms + 320_000, "heart_rate": 450},
                # Empty item -> counted in rejected
                {"measured_at": base_ms + 330_000},
            ]
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body == {"status": "ok", "accepted": 3, "rejected": 2}

    # Verify latest HR & battery updated
    assert (
        client.get("/api/v1/data/heart_rate/latest", headers=auth_headers).json()["data"][
            "heart_rate"
        ]
        == 120
    )
    assert (
        client.get("/api/v1/data/battery_level/latest", headers=auth_headers).json()["data"][
            "battery_level"
        ]["percent"]
        == 89
    )

    # Verify daily rollup reflects batch ingestion
    daily = client.get("/api/v1/statistics/daily?days=0", headers=auth_headers)
    assert daily.status_code == 200
    days = daily.json()["days"]
    assert len(days) >= 1
    assert sum(d["sample_count"] for d in days) == 3

    # Verify intraday 5m bucket query returns 2 distinct buckets
    intraday = client.get(
        "/api/v1/data/heart_rate",
        params={"from": base_ms, "to": base_ms + 600_000, "bucket": "5m"},
        headers=auth_headers,
    )
    assert intraday.status_code == 200
    pts = intraday.json()["points"]
    assert len(pts) == 2
    assert pts[0]["min_bpm"] == 70
    assert pts[0]["max_bpm"] == 90
    assert pts[0]["avg_bpm"] == 80.0
    assert pts[0]["sample_count"] == 2
    assert pts[1]["min_bpm"] == 120
    assert pts[1]["sample_count"] == 1

    # Invalid bucket rejected
    bad_bucket = client.get(
        "/api/v1/data/heart_rate?bucket=2m",
        headers=auth_headers,
    )
    assert bad_bucket.status_code == 400


async def test_daily_rollup_lazy_backfill_from_raw_samples(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    me = client.get("/api/v1/auth/me", headers=auth_headers).json()
    user_id = me["id"]
    ts = now_ms() - 86400 * 1000
    factory = get_session_factory()
    async with factory() as db:
        db.add_all(
            [
                HeartRateSampleModel(user_id=user_id, bpm=65, measured_at=ts),
                HeartRateSampleModel(user_id=user_id, bpm=135, measured_at=ts + 15_000),
            ]
        )
        await db.commit()

    res = client.get("/api/v1/statistics/daily?days=0", headers=auth_headers)
    assert res.status_code == 200
    days = res.json()["days"]
    assert len(days) == 1
    assert days[0]["min_bpm"] == 65
    assert days[0]["max_bpm"] == 135
    assert days[0]["sample_count"] == 2


def test_db_backed_ingestion_pause_persists_across_cache_clear(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    p_res = client.post(
        "/api/v1/data/ingestion_pause",
        headers=auth_headers,
        json={"duration_seconds": 300},
    )
    assert p_res.status_code == 200

    # Simulate multi-worker / restart by clearing process-local cache
    HeartRateService._ingestion_pauses.clear()

    # Batch ingestion must see the DB-backed pause and reject samples
    b_res = client.post(
        "/api/v1/data/batch",
        headers=auth_headers,
        json={"samples": [{"measured_at": now_ms(), "heart_rate": 88}]},
    )
    assert b_res.status_code == 200
    assert b_res.json()["accepted"] == 0
    assert b_res.json()["rejected"] == 1

    # Clearing pause deletes DB record so ingestion resumes
    assert client.delete("/api/v1/data/ingestion_pause", headers=auth_headers).status_code == 200
    HeartRateService._ingestion_pauses.clear()
    b_res2 = client.post(
        "/api/v1/data/batch",
        headers=auth_headers,
        json={"samples": [{"measured_at": now_ms(), "heart_rate": 88}]},
    )
    assert b_res2.json()["accepted"] == 1


def test_obs_v2_widget_put_and_revocable_share_token(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    w_create = client.post(
        "/api/v1/widgets",
        headers=auth_headers,
        json={"name": "Overlay V1", "configuration": {"font": "Inter"}},
    )
    assert w_create.status_code == 200
    widget_id = w_create.json()["widget"]["id"]
    assert w_create.json()["widget"]["share_token"] is None

    # In-place PUT preserves widget_id
    w_put = client.put(
        f"/api/v1/widgets/{widget_id}",
        headers=auth_headers,
        json={"name": "Overlay V2", "configuration": {"font": "Roboto", "sound_alert_bpm": 150}},
    )
    assert w_put.status_code == 200
    assert w_put.json()["widget"]["id"] == widget_id
    assert w_put.json()["widget"]["name"] == "Overlay V2"

    # Before token rotation, legacy public access without token works
    assert client.get(f"/api/v1/widgets/public/{widget_id}").status_code == 200

    # Rotate revocable share_token
    rot = client.post(f"/api/v1/widgets/{widget_id}/rotate-token", headers=auth_headers)
    assert rot.status_code == 200
    share_token = rot.json()["widget"]["share_token"]
    assert isinstance(share_token, str) and len(share_token) >= 32

    # Public HTTP without or with wrong token fails with 403
    assert client.get(f"/api/v1/widgets/public/{widget_id}").status_code == 403
    assert client.get(f"/api/v1/widgets/public/{widget_id}?token=wrong").status_code == 403

    # Public HTTP with matching token succeeds and redacts share_token
    pub_ok = client.get(f"/api/v1/widgets/public/{widget_id}?token={share_token}")
    assert pub_ok.status_code == 200
    assert pub_ok.json()["widget"]["share_token"] is None

    # Public WS without token fails; with matching token connects
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect(f"/api/v2/data/real_time?widget_id={widget_id}"),
    ):
        pass

    with client.websocket_connect(
        f"/api/v2/data/real_time?widget_id={widget_id}&token={share_token}"
    ) as ws:
        assert ws is not None


async def test_account_sessions_providers_and_gdpr_delete(
    client: TestClient,
    tmp_path: Path,
) -> None:
    cb = client.post("/api/v1/auth/oauth/discord/callback", json={"code": "mock_code_gdpr"})
    assert cb.status_code == 200
    tokens = cb.json()
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    user_id = tokens["user"]["id"]

    # 1. List active sessions
    s_res = client.get("/api/v1/auth/sessions", headers=headers)
    assert s_res.status_code == 200
    assert len(s_res.json()["sessions"]) == 1

    # 2. List providers & block unlinking last remaining provider
    p_res = client.get("/api/v1/auth/providers", headers=headers)
    assert p_res.status_code == 200
    assert [p["provider"] for p in p_res.json()["providers"]] == ["discord"]

    last_unlink = client.delete("/api/v1/auth/providers/discord", headers=headers)
    assert last_unlink.status_code == 409

    # Link a second verified provider -> now unlinking discord succeeds
    factory = get_session_factory()
    async with factory() as db:
        await AuthService.upsert_oauth_user(
            db=db,
            provider="google",
            provider_user_id="google-gdpr-link",
            email=tokens["user"]["email"],
            username="GdprUser",
            avatar_url=None,
            email_verified=True,
        )
    unlink_ok = client.delete("/api/v1/auth/providers/discord", headers=headers)
    assert unlink_ok.status_code == 200

    # 3. Upload a photo so we verify GDPR delete wipes backing storage too
    fake_jpg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01gdpr_photo\xff\xd9"
    up_res = client.post(
        "/api/v1/media/photos",
        headers=headers,
        files={"file": ("gdpr.jpg", fake_jpg, "image/jpeg")},
    )
    assert up_res.status_code == 201
    media_files_before = list((tmp_path / "media").rglob("*.jpg"))
    assert len(media_files_before) == 1

    # 4. Revoke all sessions invalidates existing JWT immediately
    rev = client.post("/api/v1/auth/sessions/revoke-all", headers=headers)
    assert rev.status_code == 200
    assert rev.json()["revoked_count"] >= 1
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401

    # Re-login to perform GDPR account deletion
    cb2 = client.post("/api/v1/auth/oauth/google/callback", json={"code": "mock_code_gdpr2"})
    assert cb2.status_code == 200
    # Wait: mock_code_gdpr2 creates a separate google user; instead issue fresh token for user_id
    async with factory() as db:
        from src.models.user import User

        user_row = await db.get(User, user_id)
        assert user_row is not None
        fresh = await AuthService.issue_tokens_for_user(db, user_row)
    fresh_headers = {"Authorization": f"Bearer {fresh.access_token}"}

    # Missing confirm=true fails
    assert client.delete("/api/v1/auth/me", headers=fresh_headers).status_code == 400
    # confirm=true deletes user + cascades DB + deletes backing photo file
    del_res = client.delete("/api/v1/auth/me?confirm=true", headers=fresh_headers)
    assert del_res.status_code == 200
    assert del_res.json()["status"] == "deleted"
    assert client.get("/api/v1/auth/me", headers=fresh_headers).status_code == 401
    assert list((tmp_path / "media").rglob("*.jpg")) == []


def test_sync_pagination_clock_skew_date_conflict_and_streaming_backup(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    # 1. Push 3 entries including one with far-future client clock skew (year 2099)
    far_future = now_ms() + (365 * 86400 * 1000 * 50)
    push = client.post(
        "/api/v1/sync/push",
        headers=auth_headers,
        json={
            "entries": [
                {"id": "e1", "date": "2026-10-01", "score": 3, "updated_at": 1000},
                {"id": "e2", "date": "2026-10-02", "score": 4, "updated_at": 2000},
                {"id": "e3", "date": "2026-10-03", "score": 5, "updated_at": far_future},
            ]
        },
    )
    assert push.status_code == 200

    # Verify clock skew was clamped to <= now_ms() + 300_000
    pull_all = client.get("/api/v1/sync/pull?since=0", headers=auth_headers).json()
    e3 = next(e for e in pull_all["entries"] if e["id"] == "e3")
    assert e3["updated_at"] <= now_ms() + 305_000

    # 2. Cursor pagination on /sync/pull
    page1 = client.get("/api/v1/sync/pull?since=0&limit=2", headers=auth_headers).json()
    assert len(page1["entries"]) == 2
    assert page1["has_more"] is True
    assert page1["next_cursor"] is not None

    page2 = client.get(
        "/api/v1/sync/pull",
        params={"since": 0, "limit": 2, "cursor": page1["next_cursor"]},
        headers=auth_headers,
    ).json()
    assert len(page2["entries"]) == 1
    assert page2["has_more"] is False
    assert page2["next_cursor"] is None
    assert {e["id"] for e in page1["entries"] + page2["entries"]} == {"e1", "e2", "e3"}

    # 3. Date-mutation conflict returns 409 cleanly instead of 500
    conflict = client.post(
        "/api/v1/sync/entries/push",
        headers=auth_headers,
        json={"entries": [{"id": "e1", "date": "2026-10-02", "score": 2, "updated_at": 5000}]},
    )
    assert conflict.status_code == 409

    # 4. Photo pagination header X-Next-Cursor
    for idx in range(3):
        jpg = (
            b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01img_"
            + str(idx).encode()
            + b"\xff\xd9"
        )
        assert (
            client.post(
                "/api/v1/media/photos",
                headers=auth_headers,
                files={"file": (f"p{idx}.jpg", jpg, "image/jpeg")},
            ).status_code
            == 201
        )
    p1 = client.get("/api/v1/media/photos?limit=2", headers=auth_headers)
    assert p1.status_code == 200
    assert len(p1.json()) == 2
    assert "x-next-cursor" in p1.headers
    p2 = client.get(
        "/api/v1/media/photos",
        params={"limit": 2, "cursor": p1.headers["x-next-cursor"]},
        headers=auth_headers,
    )
    assert p2.status_code == 200
    assert len(p2.json()) == 1

    # 5. Streaming V2 backup includes e2ee_slots and telemetry_widgets
    client.put(
        "/api/v1/e2ee/slots",
        headers=auth_headers,
        json={"slots": [{"slot": "device:dev1", "wrap_type": "device", "data": {"iv": "AA"}}]},
    )
    client.post(
        "/api/v1/widgets",
        headers=auth_headers,
        json={"name": "Backup Widget", "configuration": {}},
    )
    v2_res = client.get("/api/v1/backup/export?format=v2", headers=auth_headers)
    assert v2_res.status_code == 200
    v2_data = v2_res.json()
    assert any(s["slot"] == "device:dev1" for s in v2_data["e2ee_slots"])
    assert any(w["name"] == "Backup Widget" for w in v2_data["telemetry_widgets"])


def test_request_id_and_health_503_on_db_outage(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import src.main as main_mod

    # X-Request-ID generated or echoed
    r1 = client.get("/health", headers={"X-Request-ID": "trace-abc-123"})
    assert r1.status_code == 200
    assert r1.headers["x-request-id"] == "trace-abc-123"

    # Simulated DB outage returns HTTP 503
    class _BrokenEngine:
        def connect(self) -> Any:
            raise RuntimeError("db offline")

    monkeypatch.setattr(main_mod, "get_engine", lambda: _BrokenEngine())
    r_down = client.get("/health")
    assert r_down.status_code == 503
    assert r_down.json()["status"] == "degraded"
    assert r_down.json()["database"] == "unavailable"


async def test_janitor_prunes_expired_tokens_tombstones_and_orphans(
    client: TestClient,
    auth_headers: dict[str, str],
    tmp_path: Path,
) -> None:
    user_id = client.get("/api/v1/auth/me", headers=auth_headers).json()["id"]
    now = now_ms()
    old_95d = now - (95 * 86400 * 1000)
    old_10d = now - (10 * 86400 * 1000)

    orphan_file = tmp_path / "media" / user_id / "ab" / "orphan.jpg"
    orphan_file.parent.mkdir(parents=True, exist_ok=True)
    orphan_file.write_bytes(b"stale")

    factory = get_session_factory()
    async with factory() as db:
        db.add(
            RefreshToken(
                user_id=user_id,
                jti="expired-rt-jti",
                expires_at=old_10d,
                is_revoked=False,
                created_at=old_95d,
            )
        )
        db.add(
            WatchPairCodeModel(
                code="999999",
                device_secret="sec",
                expires_at=now - 1000,
                created_at=now - 2000,
            )
        )
        db.add(
            RateLimitEventModel(
                bucket_key="test:ip",
                occurred_at_ms=now - 7_200_000,
            )
        )
        db.add(
            DayEntryModel(
                id="old-tombstone",
                user_id=user_id,
                date="2024-01-01",
                score=1,
                scores=[1],
                created_at=old_95d,
                updated_at=old_95d,
                synced_at=old_95d,
                is_deleted=True,
            )
        )
        db.add(
            EntryPhotoModel(
                id="old-photo",
                user_id=user_id,
                sha256="a" * 64,
                storage_backend="local",
                storage_key=f"{user_id}/ab/orphan.jpg",
                original_filename="orphan.jpg",
                mime_type="image/jpeg",
                size_bytes=5,
                created_at=old_95d,
                is_deleted=True,
            )
        )
        await db.commit()

        summary = await JanitorService.run_once(db)
        assert summary["refresh_tokens"] >= 1
        assert summary["pair_codes"] >= 1
        assert summary["rate_limits"] >= 1
        assert summary["tombstones"] >= 1
        assert summary["orphaned_photos"] >= 1
        assert not orphan_file.exists()

        remaining = (
            await db.execute(select(DayEntryModel).where(DayEntryModel.id == "old-tombstone"))
        ).scalar_one_or_none()
        assert remaining is None
