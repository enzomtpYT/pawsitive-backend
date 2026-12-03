import asyncio
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient
from src.core.security import now_ms
from src.services.heart_rate_service import HeartRateService


def test_heart_rate_http_write_and_read(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    HeartRateService._latest_samples.clear()
    HeartRateService._latest_battery.clear()

    # 1. Reading latest when no data exists should return 412 Precondition Failed
    res_empty = client.get("/api/v1/data/heart_rate/latest", headers=auth_headers)
    assert res_empty.status_code == 412
    assert "User doesn't have any heart rate data" in res_empty.json()["detail"]

    res_bat_empty = client.get("/api/v1/data/battery_level/latest", headers=auth_headers)
    assert res_bat_empty.status_code == 412

    # 2. Malformed write with neither heart_rate nor battery_level returns 400
    res_bad = client.post(
        "/api/v1/data",
        headers=auth_headers,
        json={"measured_at": 1709312400000, "data": {}},
    )
    assert res_bad.status_code == 400

    # 3. Ingest heart rate and battery level via POST /api/v1/data
    ts = now_ms() - 5000
    res_write = client.post(
        "/api/v1/data",
        headers=auth_headers,
        json={
            "measured_at": ts,
            "data": {"heart_rate": 78, "battery_level": {"percent": 86}},
        },
    )
    assert res_write.status_code == 200
    assert res_write.json() == {"status": "ok"}

    # 4. Read latest heart rate in JSON and plain text
    res_latest = client.get("/api/v1/data/heart_rate/latest", headers=auth_headers)
    assert res_latest.status_code == 200
    data = res_latest.json()
    assert data["measured_at"] == ts
    assert data["data"]["heart_rate"] == 78

    # 5. Clear in-memory cache to verify DB-backed persistence for both HR and Battery
    HeartRateService._latest_samples.clear()
    HeartRateService._latest_battery.clear()

    res_db = client.get("/api/v1/data/heart_rate/latest", headers=auth_headers)
    assert res_db.status_code == 200
    assert res_db.json()["data"]["heart_rate"] == 78

    res_bat_db = client.get("/api/v1/data/battery_level/latest", headers=auth_headers)
    assert res_bat_db.status_code == 200
    assert res_bat_db.json()["data"]["battery_level"]["percent"] == 86

    # 6. Read latest in text/plain format
    res_plain = client.get(
        "/api/v1/data/heart_rate/latest?response_mode=text_plain_only_heart_rate",
        headers=auth_headers,
    )
    assert res_plain.status_code == 200
    assert res_plain.text == "78"

    res_bat_plain = client.get(
        "/api/v1/data/battery_level/latest?response_mode=text_plain_only_heart_rate",
        headers=auth_headers,
    )
    assert res_bat_plain.status_code == 200
    assert res_bat_plain.text == "86"

    # 7. Invalid response_mode returns 422
    res_invalid_mode = client.get(
        "/api/v1/data/battery_level/latest?response_mode=legacy_json",
        headers=auth_headers,
    )
    assert res_invalid_mode.status_code == 422

    # 8. Statistics endpoint for 24h, 7d, 30d
    client.post(
        "/api/v1/data",
        headers=auth_headers,
        json={"measured_at": ts + 2000, "data": {"heart_rate": 92}},
    )
    res_stats = client.get("/api/v1/statistics?time_range=24h", headers=auth_headers)
    assert res_stats.status_code == 200
    stats = res_stats.json()
    assert stats["maximum_beats_per_minute"] == 92
    assert stats["minimum_beats_per_minute"] == 78
    assert stats["average_beats_per_minute"] == 85
    assert stats["streamed_duration_in_seconds"] >= 2
    assert stats["calories_burned_in_kcal"] >= 0

    res_bad_stats = client.get("/api/v1/statistics?time_range=99d", headers=auth_headers)
    assert res_bad_stats.status_code == 400


def test_token_validation_profile_and_oauth2_server(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    # 1. Validate JWT access token
    res_val = client.get("/api/v1/token/validate", headers=auth_headers)
    assert res_val.status_code == 200
    v_data = res_val.json()
    assert "token" in v_data
    assert "client_id" in v_data
    assert v_data["expires_in"] > 0

    # 2. Read profile information
    res_prof = client.get("/api/v1/profile", headers=auth_headers)
    assert res_prof.status_code == 200
    p_data = res_prof.json()
    assert "username" in p_data
    assert p_data["mobile_login"] is True

    # 3. Create scoped Personal Access Token and validate it
    res_pat = client.post(
        "/api/v1/auth/tokens",
        headers=auth_headers,
        json={"name": "Widget Token", "scopes": ["heart_rate:read"]},
    )
    assert res_pat.status_code == 201
    pat_raw = res_pat.json()["raw_token"]

    pat_val = client.get(f"/api/v1/token/validate?access_token={pat_raw}")
    assert pat_val.status_code == 200
    assert pat_val.json()["scopes"] == ["heart_rate:read"]

    # 4. OAuth2 Authorize HTML consent page
    res_consent = client.get(
        "/oauth2/authorize?response_type=token&client_id=test-client&redirect_uri=http://localhost:7385/&state=abc12345"
    )
    assert res_consent.status_code == 200
    assert "Authorize Telemetry Access" in res_consent.text

    # 5. OAuth2 Implicit Grant (response_type=token)
    res_implicit = client.get(
        "/oauth2/authorize",
        params={
            "response_type": "token",
            "client_id": "osc-chatbox",
            "redirect_uri": "http://localhost:7385/",
            "scope": "data:heart_rate:read data:statistics:read",
            "state": "state_xyz_987",
        },
        headers=auth_headers,
        follow_redirects=False,
    )
    assert res_implicit.status_code == 302
    loc = res_implicit.headers["location"]
    assert loc.startswith("http://localhost:7385/#")
    frag = parse_qs(urlparse(loc).fragment)
    assert frag["state"] == ["state_xyz_987"]
    assert frag["access_token"][0].startswith("paw_pat_")

    # 6. OAuth2 Authorization Code Grant (response_type=code) + Token Exchange
    res_code = client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": "overlay-server",
            "redirect_uri": "http://localhost/callback",
            "scope": "data:heart_rate:read,widgets:read",
            "state": "code_state_111",
        },
        headers=auth_headers,
        follow_redirects=False,
    )
    assert res_code.status_code == 302
    code_loc = res_code.headers["location"]
    q_params = parse_qs(urlparse(code_loc).query)
    assert q_params["state"] == ["code_state_111"]
    auth_code = q_params["code"][0]

    res_tok = client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": auth_code,
            "client_id": "overlay-server",
            "redirect_uri": "http://localhost/callback",
        },
    )
    assert res_tok.status_code == 200
    tok_json = res_tok.json()
    assert tok_json["access_token"].startswith("paw_pat_")
    assert "refresh_token" in tok_json
    assert tok_json["token_type"] == "bearer"

    # Single-use enforcement: exchanging the same authorization code again must fail
    res_replay = client.post(
        "/oauth2/token",
        data={"grant_type": "authorization_code", "code": auth_code},
    )
    assert res_replay.status_code == 400

    # Refresh token grant via /oauth2/token
    res_ref = client.post(
        "/oauth2/token",
        data={"grant_type": "refresh_token", "refresh_token": tok_json["refresh_token"]},
    )
    assert res_ref.status_code == 200
    assert "access_token" in res_ref.json()


def test_widgets_crud_and_websocket_v1_v2(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    # 1. Create widget
    res_create = client.post(
        "/api/v1/widgets",
        headers=auth_headers,
        json={
            "name": "Stream Overlay",
            "configuration": {
                "heartEnabled": True,
                "heartColor": "#f72d21ff",
                "ranges": [{"from": 60, "to": 100, "color": "#04bbafff"}],
            },
        },
    )
    assert res_create.status_code == 200
    widget = res_create.json()["widget"]
    widget_id = widget["id"]
    assert widget["name"] == "Stream Overlay"
    assert widget["configuration"]["heartEnabled"] is True

    # 2. List widgets
    res_list = client.get("/api/v1/widgets", headers=auth_headers)
    assert res_list.status_code == 200
    assert any(w["id"] == widget_id for w in res_list.json()["widgets"])

    # 3. Update widget
    res_upd = client.post(
        f"/api/v1/widgets/{widget_id}",
        headers=auth_headers,
        json={"name": "Updated Overlay", "configuration": {"heartEnabled": False, "font": "Inter"}},
    )
    assert res_upd.status_code == 200
    assert res_upd.json()["widget"]["name"] == "Updated Overlay"
    assert res_upd.json()["widget"]["configuration"]["font"] == "Inter"

    # 4. Public widget endpoint for OBS Browser Source
    res_pub = client.get(f"/api/v1/widgets/public/{widget_id}")
    assert res_pub.status_code == 200
    assert res_pub.json()["widget"]["id"] == widget_id

    # 5. Create token with telemetry:read scope for WebSocket v1 & v2
    res_pat = client.post(
        "/api/v1/auth/tokens",
        headers=auth_headers,
        json={"name": "WS Token", "scopes": ["telemetry:read"]},
    )
    assert res_pat.status_code == 201
    pat_raw = res_pat.json()["raw_token"]

    # WebSocket v1 stream
    with client.websocket_connect(f"/api/v1/data/real_time?access_token={pat_raw}") as ws1:
        client.post(
            "/api/v1/data",
            headers=auth_headers,
            json={"measured_at": 1709312405000, "data": {"heart_rate": 84}},
        )
        msg1 = ws1.receive_json()
        assert msg1["data"]["heart_rate"] == 84

    # WebSocket v2 stream with heart_rate, battery_level, and ingestion_pause
    ws2_url = (
        f"/api/v2/data/real_time?access_token={pat_raw}"
        "&types=heart_rate,battery_level,ingestion_pause"
    )
    with client.websocket_connect(ws2_url) as ws2:
        client.post(
            "/api/v1/data",
            headers=auth_headers,
            json={
                "measured_at": 1709312410000,
                "data": {"heart_rate": 115, "battery_level": {"percent": 73}},
            },
        )
        hr_event = ws2.receive_json()
        assert hr_event["type"] == "heart_rate"
        assert hr_event["heartRate"]["bpm"] == 115

        bat_event = ws2.receive_json()
        assert bat_event["type"] == "battery_level"
        assert bat_event["batteryLevel"]["percent"] == 73

        # Trigger ingestion pause and verify v2 broadcast
        pause_res = client.post(
            "/api/v1/data/ingestion_pause",
            headers=auth_headers,
            json={"duration_seconds": 60},
        )
        assert pause_res.status_code == 200
        pause_event = ws2.receive_json()
        assert pause_event["type"] == "ingestion_pause"
        assert "ends_at" in pause_event["ingestionPause"]

        # Resume ingestion
        del_pause = client.delete("/api/v1/data/ingestion_pause", headers=auth_headers)
        assert del_pause.status_code == 200

    # 6. Delete widget
    res_del = client.delete(f"/api/v1/widgets/{widget_id}", headers=auth_headers)
    assert res_del.status_code == 204


def test_watch_pairing_and_websocket_write_ingestion(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    # 1. Watch requests a 6-digit pairing code + RFC 8628 device_secret
    res_init = client.post("/api/v1/watch/pair/init")
    assert res_init.status_code == 200
    init_data = res_init.json()
    code = init_data["code"]
    device_secret = init_data["device_secret"]
    assert len(code) == 6
    assert code.isdigit()
    assert len(device_secret) >= 32

    # 1b. Polling without or with wrong device_secret must fail with 403
    res_poll_no_secret = client.get(f"/api/v1/watch/pair/poll/{code}")
    assert res_poll_no_secret.status_code == 403
    res_poll_bad_secret = client.post(
        "/api/v1/watch/pair/poll",
        json={"code": code, "device_secret": "wrong_secret_value_123456"},
    )
    assert res_poll_bad_secret.status_code == 403

    # 2. Poll before approval with matching device_secret -> pending
    res_poll_pending = client.post(
        "/api/v1/watch/pair/poll",
        json={"code": code, "device_secret": device_secret},
    )
    assert res_poll_pending.status_code == 200
    assert res_poll_pending.json()["status"] == "pending"
    assert res_poll_pending.json()["access_token"] is None

    # 3. Authenticated user approves the code from WebUI / Mobile App
    res_approve = client.post(
        "/api/v1/watch/pair/approve",
        headers=auth_headers,
        json={"code": code, "device_name": "Wear OS Smartwatch"},
    )
    assert res_approve.status_code == 200
    assert res_approve.json()["status"] == "approved"

    # 4. Watch polls again with device_secret -> receives approved PAT and server_url
    res_poll_done = client.post(
        "/api/v1/watch/pair/poll",
        json={"code": code, "device_secret": device_secret},
    )
    assert res_poll_done.status_code == 200
    done_data = res_poll_done.json()
    assert done_data["status"] == "approved"
    watch_pat = done_data["access_token"]
    assert watch_pat.startswith("paw_pat_")

    # 5. Polling consumed code returns 404
    res_poll_consumed = client.post(
        "/api/v1/watch/pair/poll",
        json={"code": code, "device_secret": device_secret},
    )
    assert res_poll_consumed.status_code == 404

    # 6. Watch streams heart rate + battery over WebSocket v1 using the paired PAT
    with client.websocket_connect(f"/api/v1/data/real_time?access_token={watch_pat}") as ws_watch:
        ws_watch.send_json(
            {
                "type": "heart_rate",
                "data": {"heart_rate": 91, "battery": 88},
                "measured_at": "2026-10-21T19:00:00Z",
            }
        )
        # First message is broadcast (since watch token also has read scope), second is ack
        msg_a = ws_watch.receive_json()
        msg_b = ws_watch.receive_json()
        acks = [m for m in (msg_a, msg_b) if m.get("status") == "ok"]
        assert len(acks) == 1
        assert acks[0]["heart_rate"] == 91

    # 7. Verify latest heart rate and battery were persisted
    res_hr = client.get("/api/v1/data/heart_rate/latest", headers=auth_headers)
    assert res_hr.status_code == 200
    assert res_hr.json()["data"]["heart_rate"] == 91

    res_bat = client.get("/api/v1/data/battery_level/latest", headers=auth_headers)
    assert res_bat.status_code == 200
    assert res_bat.json()["data"]["battery_level"]["percent"] == 88


def test_session_bridge_lifecycle_and_parsing(
    client: TestClient,
    auth_headers: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import src.services.heart_rate_service as hr_mod
    from src.services.heart_rate_service import extract_session_id, parse_session_bridge_frame

    class _FakeBridgeWS:
        async def __aenter__(self) -> "_FakeBridgeWS":
            return self

        async def __aexit__(self, *_args: Any) -> None:
            return None

        async def send(self, _msg: str) -> None:
            return None

        def __aiter__(self) -> "_FakeBridgeWS":
            return self

        async def __anext__(self) -> str:
            await asyncio.sleep(60)
            raise StopAsyncIteration

    monkeypatch.setattr(hr_mod, "_get_relay_bridge_host", lambda: "relay.example.test")
    monkeypatch.setattr(hr_mod, "_get_relay_bridge_key", lambda: "test-relay-key")
    monkeypatch.setattr(hr_mod.websockets, "connect", lambda *_a, **_kw: _FakeBridgeWS())

    assert extract_session_id("1234") == "1234"
    assert extract_session_id("Session ID: 482910") == "482910"
    assert extract_session_id("https://example.org/ab12cd") == "ab12cd"
    assert extract_session_id("https://example.org/?id=test99") == "test99"

    assert (
        parse_session_bridge_frame(
            '{"event":"hr_update","payload":{"hr":79},"ref":null,"topic":"hr:session-1234"}'
        )
        == 79
    )
    assert parse_session_bridge_frame({"heartRate": 88}) == 88
    assert (
        parse_session_bridge_frame(
            '{"topic":"phoenix","event":"phx_reply","payload":{"status":"ok"}}'
        )
        is None
    )

    # Check initial status
    res_status_0 = client.get("/api/v1/data/session_bridge/status", headers=auth_headers)
    assert res_status_0.status_code == 200
    assert res_status_0.json()["active"] is False

    # Start downstream session bridge
    res_start = client.post(
        "/api/v1/data/session_bridge/start",
        headers=auth_headers,
        json={"session_id": "session-1234"},
    )
    assert res_start.status_code == 200
    assert res_start.json()["active"] is True
    assert res_start.json()["session_id"] == "session-1234"

    # Check active status
    res_status_1 = client.get("/api/v1/data/session_bridge/status", headers=auth_headers)
    assert res_status_1.status_code == 200
    assert res_status_1.json()["active"] is True

    # Stop bridge
    res_stop = client.post("/api/v1/data/session_bridge/stop", headers=auth_headers)
    assert res_stop.status_code == 200
    assert res_stop.json()["active"] is False
    assert res_stop.json()["status"] == "disconnected"


def test_daily_heart_rate_history_aggregation(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    res_empty = client.get("/api/v1/statistics/daily?days=30", headers=auth_headers)
    assert res_empty.status_code == 200
    assert res_empty.json() == {"days": []}

    day_ms = 24 * 3600 * 1000
    now = now_ms()
    day_1_base = now - (2 * day_ms)
    day_2_base = now - day_ms

    # Day 1: 4 samples spanning resting, light, cardio, peak (30s apart)
    for idx, bpm in enumerate([64, 102, 132, 154]):
        r = client.post(
            "/api/v1/data",
            headers=auth_headers,
            json={"measured_at": day_1_base + (idx * 30_000), "data": {"heart_rate": bpm}},
        )
        assert r.status_code == 200

    # Day 2: 2 resting samples
    for idx, bpm in enumerate([68, 72]):
        r = client.post(
            "/api/v1/data",
            headers=auth_headers,
            json={"measured_at": day_2_base + (idx * 30_000), "data": {"heart_rate": bpm}},
        )
        assert r.status_code == 200

    res = client.get("/api/v1/statistics/daily?days=30", headers=auth_headers)
    assert res.status_code == 200
    body = res.json()
    assert len(body["days"]) >= 2

    first_day = body["days"][0]
    assert first_day["min_bpm"] == 64
    assert first_day["max_bpm"] == 154
    assert first_day["resting_bpm"] == 64
    assert first_day["sample_count"] == 4
    assert first_day["zone_light_min"] > 0
    assert first_day["zone_cardio_min"] > 0
    assert first_day["zone_peak_min"] > 0

    # days=0 returns all history
    res_all = client.get("/api/v1/statistics/daily?days=0", headers=auth_headers)
    assert res_all.status_code == 200
    assert len(res_all.json()["days"]) == len(body["days"])
