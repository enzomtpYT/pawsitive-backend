from fastapi.testclient import TestClient


def test_heart_rate_http_write_and_read(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    # 1. Reading latest when no data exists should return 412 Precondition Failed
    res_empty = client.get("/api/v1/data/heart_rate/latest", headers=auth_headers)
    assert res_empty.status_code == 412
    assert "User doesn't have any heart rate data" in res_empty.json()["detail"]

    # 2. Ingest heart rate via POST /api/v1/data
    ts = 1709312400000
    res_write = client.post(
        "/api/v1/data",
        headers=auth_headers,
        json={"measured_at": ts, "data": {"heart_rate": 78}},
    )
    assert res_write.status_code == 200
    assert res_write.json() == {"status": "ok"}

    # 3. Read latest in standard JSON format
    res_latest = client.get("/api/v1/data/heart_rate/latest", headers=auth_headers)
    assert res_latest.status_code == 200
    data = res_latest.json()
    assert data["measured_at"] == ts
    assert data["data"]["heart_rate"] == 78

    # 4. Read latest in text/plain format
    res_plain = client.get(
        "/api/v1/data/heart_rate/latest?response_mode=text_plain_only_heart_rate",
        headers=auth_headers,
    )
    assert res_plain.status_code == 200
    assert res_plain.text == "78"
    assert "text/plain" in res_plain.headers["content-type"]


def test_token_validation_and_profile_endpoints(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    # 1. Validate JWT access token
    res_val = client.get("/api/v1/token/validate", headers=auth_headers)
    assert res_val.status_code == 200
    v_data = res_val.json()
    assert "token" in v_data
    assert "client_id" in v_data
    assert "scopes" in v_data
    assert v_data["expires_in"] > 0

    # 2. Read profile information
    res_prof = client.get("/api/v1/profile", headers=auth_headers)
    assert res_prof.status_code == 200
    p_data = res_prof.json()
    assert "username" in p_data
    assert p_data["mobile_login"] is True

    # 3. Create scoped Personal Access Token and validate it
    create_token_res = client.post(
        "/api/v1/auth/tokens",
        headers=auth_headers,
        json={
            "name": "Live Wearable Widget",
            "scopes": ["data:heart_rate:read", "data:heart_rate:write"],
            "expires_in_days": 30,
        },
    )
    assert create_token_res.status_code == 201
    pat_raw = create_token_res.json()["raw_token"]

    pat_val = client.get(
        f"/api/v1/token/validate?access_token={pat_raw}",
    )
    assert pat_val.status_code == 200
    assert pat_val.json()["token"] == pat_raw
    assert "data:heart_rate:read" in pat_val.json()["scopes"]

    # 4. Revoke token via POST /oauth2/revoke
    revoke_res = client.post(
        "/oauth2/revoke",
        data={"token": pat_raw},
    )
    assert revoke_res.status_code == 200

    # 5. Revoked token can no longer authenticate
    expired_val = client.get(f"/api/v1/token/validate?access_token={pat_raw}")
    assert expired_val.status_code == 401


def test_websocket_real_time_stream(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    # Create a PAT for the websocket connection
    token_res = client.post(
        "/api/v1/auth/tokens",
        headers=auth_headers,
        json={
            "name": "WebSocket Subscriber",
            "scopes": ["data:heart_rate:read", "data:heart_rate:write"],
            "expires_in_days": 1,
        },
    )
    token_raw = token_res.json()["raw_token"]

    # Connect WebSocket client
    with client.websocket_connect(f"/api/v1/data/real_time?access_token={token_raw}") as ws:
        # Ingest a heart rate sample via HTTP
        write_res = client.post(
            "/api/v1/data",
            headers={"Authorization": f"Bearer {token_raw}"},
            json={"measured_at": 1709312500000, "data": {"heart_rate": 84}},
        )
        assert write_res.status_code == 200

        # Receive broadcast over WebSocket
        msg = ws.receive_json()
        assert msg["measured_at"] == 1709312500000
        assert msg["data"]["heart_rate"] == 84
