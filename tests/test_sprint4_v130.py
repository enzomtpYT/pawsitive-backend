"""Sprint 4 v1.3.0 additive schema, HRV/RR ingestion, habit goals, and encrypted audio tests."""

from pathlib import Path

from fastapi.testclient import TestClient
from src.core.database import get_session_factory
from src.core.security import now_ms
from src.models.entry import EntryAudioModel
from src.services.janitor_service import JanitorService


def test_v130_additive_sync_categories_and_e2ee_stripping(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    # 1. Push additive entry fields + category goals
    push = client.post(
        "/api/v1/sync/push",
        headers=auth_headers,
        json={
            "categories": [
                {
                    "id": "cat-water",
                    "name": "Water",
                    "type": "counter",
                    "unit": "cups",
                    "goal_value": 8.0,
                    "goal_period": "daily",
                    "updated_at": 1000,
                }
            ],
            "entries": [
                {
                    "id": "entry-v130-plain",
                    "date": "2026-11-01",
                    "score": 4,
                    "scores": [3, 4],
                    "score_timestamps": [1761980000000, 1762010000000],
                    "audio_notes": [
                        {"id": "aud-1", "duration_ms": 14500, "transcript": "Morning walk"}
                    ],
                    "health_metrics": {
                        "sleep_minutes": 460,
                        "steps": 9200,
                        "hrv_rmssd_ms": 52.5,
                        "resting_hr": 58,
                    },
                    "updated_at": 2000,
                },
                {
                    "id": "entry-v130-enc",
                    "date": "2026-11-02",
                    "is_encrypted": True,
                    "payload": "pawenc1:ZW5jcnlwdGVkX3YxMzA=",
                    "score_timestamps": [1762060000000],
                    "audio_notes": [{"id": "aud-secret", "duration_ms": 5000}],
                    "health_metrics": {"sleep_minutes": 420},
                    "updated_at": 2000,
                },
            ],
        },
    )
    assert push.status_code == 200

    # 2. Verify pull round-trips plaintext fields AND strips encrypted entry plaintext fields
    pulled = client.get("/api/v1/sync/pull?since=0", headers=auth_headers).json()
    cat = next(c for c in pulled["categories"] if c["id"] == "cat-water")
    assert cat["goal_value"] == 8.0
    assert cat["goal_period"] == "daily"

    by_id = {e["id"]: e for e in pulled["entries"]}
    plain = by_id["entry-v130-plain"]
    assert plain["score_timestamps"] == [1761980000000, 1762010000000]
    assert plain["audio_notes"][0]["id"] == "aud-1"
    assert plain["health_metrics"]["sleep_minutes"] == 460
    assert plain["health_metrics"]["hrv_rmssd_ms"] == 52.5

    enc = by_id["entry-v130-enc"]
    assert enc["is_encrypted"] is True
    assert enc["score_timestamps"] == []
    assert enc["audio_notes"] == []
    assert enc["health_metrics"] == {}

    # 3. Verify V2 backup export/import preserves additive fields
    v2 = client.get("/api/v1/backup/export?format=v2", headers=auth_headers).json()
    assert v2["categories"][0]["goal_value"] == 8.0
    assert v2["entries"][0]["health_metrics"]["steps"] == 9200
    imp = client.post("/api/v1/backup/import", headers=auth_headers, json=v2)
    assert imp.status_code == 200
    assert imp.json()["imported_entries"] >= 2


def test_v130_hrv_rr_ingestion_validation_ws_and_daily_rollup(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    ts = now_ms() - 60_000

    # 1. Single POST /data auto-computes RMSSD from rr_intervals_ms ([800, 840, 800, 840] -> 40.0)
    r1 = client.post(
        "/api/v1/data",
        headers=auth_headers,
        json={
            "measured_at": ts,
            "data": {
                "heart_rate": 74,
                "rr_intervals_ms": [800.0, 840.0, 800.0, 840.0],
            },
        },
    )
    assert r1.status_code == 200

    # 2. Invalid RR interval (<250ms) rejected on single POST with 422
    r_bad = client.post(
        "/api/v1/data",
        headers=auth_headers,
        json={
            "measured_at": ts + 1000,
            "data": {"heart_rate": 75, "rr_intervals_ms": [100.0, 800.0]},
        },
    )
    assert r_bad.status_code == 422

    # 3. Batch POST /data/batch handles explicit hrv_rmssd, auto-RR, and rejects invalid HRV
    r_batch = client.post(
        "/api/v1/data/batch",
        headers=auth_headers,
        json={
            "samples": [
                {"measured_at": ts + 5_000, "data": {"heart_rate": 72, "hrv_rmssd": 60.0}},
                {"measured_at": ts + 10_000, "heart_rate": 70, "rr_intervals_ms": [9999.0]},
            ]
        },
    )
    assert r_batch.status_code == 200
    assert r_batch.json() == {"status": "ok", "accepted": 1, "rejected": 1}

    # 4. Daily rollup exposes avg_hrv_rmssd = mean(40.0, 60.0) = 50.0
    daily = client.get("/api/v1/statistics/daily?days=7", headers=auth_headers).json()
    assert len(daily["days"]) == 1
    assert daily["days"][0]["avg_hrv_rmssd"] == 50.0

    # 5. WS v2 receives hrv_rmssd alongside bpm
    pat_res = client.post(
        "/api/v1/auth/tokens",
        headers=auth_headers,
        json={"name": "HRV WS PAT", "scopes": ["telemetry:read", "telemetry:write"]},
    )
    pat = pat_res.json()["raw_token"]
    with client.websocket_connect(
        f"/api/v2/data/real_time?access_token={pat}&types=heart_rate"
    ) as ws:
        client.post(
            "/api/v1/data",
            headers=auth_headers,
            json={"measured_at": ts + 20_000, "data": {"heart_rate": 68, "hrv_rmssd": 55.5}},
        )
        evt = ws.receive_json()
        assert evt["type"] == "heart_rate"
        assert evt["heartRate"]["bpm"] == 68
        assert evt["heartRate"]["hrv_rmssd"] == 55.5


async def test_v130_audio_media_crud_paw1_and_cleanup(
    client: TestClient,
    auth_headers: dict[str, str],
    tmp_path: Path,
) -> None:
    # 1. Reject invalid magic bytes
    bad = client.post(
        "/api/v1/media/audio",
        headers=auth_headers,
        files={"file": ("evil.webm", b"<html>not audio</html>", "audio/webm")},
    )
    assert bad.status_code == 415

    # 2. Upload plaintext WebM memo
    webm_bytes = b"\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01mock_webm_opus_audio_payload"
    up_webm = client.post(
        "/api/v1/media/audio",
        headers=auth_headers,
        data={"entry_id": "entry-aud-1", "duration_ms": "12300"},
        files={"file": ("memo.webm", webm_bytes, "audio/webm")},
    )
    assert up_webm.status_code == 201
    aud1 = up_webm.json()
    assert aud1["mime_type"] == "audio/webm"
    assert aud1["duration_ms"] == 12300
    assert aud1["download_url"] == f"/api/v1/media/audio/{aud1['id']}"

    # 3. Upload PAW1 encrypted audio blob
    paw1_audio = b"PAW1" + b"\x11" * 12 + b"\x22" * 16 + b"encrypted_opus_bytes"
    up_enc = client.post(
        "/api/v1/media/audio",
        headers=auth_headers,
        data={"entry_id": "entry-aud-1", "duration_ms": "8000"},
        files={"file": ("memo.paw1", paw1_audio, "application/octet-stream")},
    )
    assert up_enc.status_code == 201
    aud2 = up_enc.json()
    assert aud2["mime_type"] == "application/octet-stream"

    # 4. Download with security headers + ETag 304
    dl = client.get(f"/api/v1/media/audio/{aud2['id']}", headers=auth_headers)
    assert dl.status_code == 200
    assert dl.content == paw1_audio
    assert dl.headers["x-content-type-options"] == "nosniff"
    assert dl.headers["content-security-policy"] == "sandbox"
    dl_304 = client.get(
        f"/api/v1/media/audio/{aud2['id']}",
        headers={**auth_headers, "If-None-Match": dl.headers["etag"]},
    )
    assert dl_304.status_code == 304

    # 5. List with pagination header
    list_p1 = client.get("/api/v1/media/audio?limit=1", headers=auth_headers)
    assert list_p1.status_code == 200
    assert len(list_p1.json()) == 1
    assert "x-next-cursor" in list_p1.headers

    # 6. V2 backup includes audio metadata
    v2 = client.get("/api/v1/backup/export?format=v2", headers=auth_headers).json()
    assert len(v2["audio"]) == 2

    # 7. Delete unlinks storage file & returns 404 on subsequent download
    del_res = client.delete(f"/api/v1/media/audio/{aud1['id']}", headers=auth_headers)
    assert del_res.status_code == 204
    assert client.get(f"/api/v1/media/audio/{aud1['id']}", headers=auth_headers).status_code == 404

    # 8. Janitor prunes >90d soft-deleted audio orphans
    user_id = client.get("/api/v1/auth/me", headers=auth_headers).json()["id"]
    old_95d = now_ms() - (95 * 86400 * 1000)
    orphan_audio = tmp_path / "media" / user_id / "audio" / "cd" / "orphan.webm"
    orphan_audio.parent.mkdir(parents=True, exist_ok=True)
    orphan_audio.write_bytes(b"stale-audio")
    factory = get_session_factory()
    async with factory() as db:
        db.add(
            EntryAudioModel(
                id="old-aud",
                user_id=user_id,
                sha256="b" * 64,
                storage_backend="local",
                storage_key=f"{user_id}/audio/cd/orphan.webm",
                original_filename="orphan.webm",
                mime_type="audio/webm",
                size_bytes=11,
                created_at=old_95d,
                is_deleted=True,
            )
        )
        await db.commit()
        summary = await JanitorService.run_once(db)
        assert summary["orphaned_audio"] >= 1
        assert not orphan_audio.exists()


def test_wave4_smart_reminders_validation_and_defaults(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    # 1. Valid smart reminder (unsorted days canonicalized, camelCase alias coerced)
    #    + legacy reminder omitting days & skip_if_logged
    res = client.post(
        "/api/v1/settings/reminders",
        headers=auth_headers,
        json=[
            {
                "id": "rem-weekday",
                "hour": 20,
                "minute": 30,
                "message": "Evening check-in",
                "isEnabled": True,
                "days": [5, 1, 3, 2, 4],
                "skipIfLogged": 1,
                "updated_at": 1000,
            },
            {
                "id": "rem-legacy",
                "hour": 9,
                "minute": 0,
                "message": "Morning legacy",
                "updated_at": 1000,
            },
        ],
    )
    assert res.status_code == 200
    by_id = {r["id"]: r for r in res.json()}
    assert by_id["rem-weekday"]["days"] == [1, 2, 3, 4, 5]
    assert by_id["rem-weekday"]["skip_if_logged"] is True
    assert by_id["rem-legacy"]["days"] == [1, 2, 3, 4, 5, 6, 7]
    assert by_id["rem-legacy"]["skip_if_logged"] is False

    # 2. Invalid days payloads must be rejected with HTTP 422
    invalid_days_cases: list[object] = [
        [],
        [0, 1],
        [1, 8],
        [2, 2],
        [True, 2],
        ["1", "2"],
    ]
    for bad_days in invalid_days_cases:
        bad_res = client.post(
            "/api/v1/settings/reminders",
            headers=auth_headers,
            json=[
                {
                    "id": "rem-invalid",
                    "hour": 12,
                    "minute": 0,
                    "days": bad_days,
                    "updated_at": 2000,
                }
            ],
        )
        assert bad_res.status_code == 422, f"Expected 422 for days={bad_days!r}"


def test_wave4_smart_reminders_lww_sync_roundtrip(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    # 1. Push initial smart reminder
    p1 = client.post(
        "/api/v1/sync/push",
        headers=auth_headers,
        json={
            "reminders": [
                {
                    "id": "rem-sync-1",
                    "hour": 21,
                    "minute": 15,
                    "message": "Reflect",
                    "is_enabled": True,
                    "days": [6, 7],
                    "skip_if_logged": True,
                    "updated_at": 5000,
                }
            ]
        },
    )
    assert p1.status_code == 200
    assert p1.json()["synced_reminder_ids"] == ["rem-sync-1"]

    # 2. Older LWW write is ignored
    p_stale = client.post(
        "/api/v1/sync/push",
        headers=auth_headers,
        json={
            "reminders": [
                {
                    "id": "rem-sync-1",
                    "hour": 21,
                    "minute": 15,
                    "message": "Stale",
                    "is_enabled": True,
                    "days": [1],
                    "skip_if_logged": False,
                    "updated_at": 4000,
                }
            ]
        },
    )
    assert p_stale.status_code == 200
    pulled1 = client.get("/api/v1/sync/pull?since=0", headers=auth_headers).json()
    rem = next(r for r in pulled1["reminders"] if r["id"] == "rem-sync-1")
    assert rem["days"] == [6, 7]
    assert rem["skip_if_logged"] is True

    # 3. Newer LWW write updates days and skip_if_logged
    p_newer = client.post(
        "/api/v1/sync/push",
        headers=auth_headers,
        json={
            "reminders": [
                {
                    "id": "rem-sync-1",
                    "hour": 21,
                    "minute": 15,
                    "message": "Updated",
                    "is_enabled": True,
                    "days": [1, 3, 5],
                    "skip_if_logged": False,
                    "updated_at": 6000,
                }
            ]
        },
    )
    assert p_newer.status_code == 200
    pulled2 = client.get("/api/v1/sync/pull?since=0", headers=auth_headers).json()
    rem2 = next(r for r in pulled2["reminders"] if r["id"] == "rem-sync-1")
    assert rem2["days"] == [1, 3, 5]
    assert rem2["skip_if_logged"] is False


def test_wave4_smart_reminders_v2_backup_roundtrip(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    # 1. Save smart reminder and export V2 backup
    client.post(
        "/api/v1/settings/reminders",
        headers=auth_headers,
        json=[
            {
                "id": "rem-bak-1",
                "hour": 19,
                "minute": 45,
                "message": "Journal time",
                "is_enabled": True,
                "days": [2, 4, 6],
                "skip_if_logged": True,
                "updated_at": 7000,
            }
        ],
    )
    v2 = client.get("/api/v1/backup/export?format=v2", headers=auth_headers).json()
    exported_rem = next(r for r in v2["reminders"] if r["id"] == "rem-bak-1")
    assert exported_rem["days"] == [2, 4, 6]
    assert exported_rem["skip_if_logged"] is True

    # 2. Import modified V2 backup with both smart reminder & legacy-omitted reminder
    v2["reminders"] = [
        {
            **exported_rem,
            "days": [1, 5],
            "skip_if_logged": False,
            "updated_at": 8000,
        },
        {
            "id": "rem-bak-legacy",
            "hour": 8,
            "minute": 0,
            "message": "Legacy backup reminder",
            "is_enabled": True,
            "updated_at": 8000,
        },
    ]
    imp = client.post("/api/v1/backup/import", headers=auth_headers, json=v2)
    assert imp.status_code == 200
    assert imp.json()["imported_reminders"] == 2

    rems = {
        r["id"]: r for r in client.get("/api/v1/settings/reminders", headers=auth_headers).json()
    }
    assert rems["rem-bak-1"]["days"] == [1, 5]
    assert rems["rem-bak-1"]["skip_if_logged"] is False
    assert rems["rem-bak-legacy"]["days"] == [1, 2, 3, 4, 5, 6, 7]
    assert rems["rem-bak-legacy"]["skip_if_logged"] is False
