from fastapi.testclient import TestClient


def test_health_endpoints(client: TestClient) -> None:
    res = client.get("/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "healthy"
    assert data["database"] == "connected"
    assert data["version"] == "1.3.0"
    assert data["protocol_version"] == 1
    assert data["min_client_version"] == "1.0.0"
    if "features" in data:
        assert "unified_state_sync" in data["features"]
        assert "heart_rate_scope_ready" in data["features"]
        assert "telemetry_websocket_v2" in data["features"]
        assert "broadcast_widgets" in data["features"]


def test_oauth_authorize_urls(client: TestClient) -> None:
    discord_res = client.get("/api/v1/auth/oauth/discord/authorize")
    assert discord_res.status_code == 200
    d_data = discord_res.json()
    assert d_data["provider"] == "discord"
    assert "discord.com/api/oauth2/authorize" in d_data["authorization_url"]
    assert len(d_data["state"]) >= 16

    google_res = client.get("/api/v1/auth/oauth/google/authorize")
    assert google_res.status_code == 200
    g_data = google_res.json()
    assert g_data["provider"] == "google"
    assert "accounts.google.com/o/oauth2/v2/auth" in g_data["authorization_url"]

    voidauth_res = client.get(
        "/api/v1/auth/oauth/voidauth/authorize",
        params={"code_challenge": "test_challenge_123", "code_challenge_method": "S256"},
    )
    assert voidauth_res.status_code == 200
    v_data = voidauth_res.json()
    assert v_data["provider"] == "voidauth"
    assert "/oidc/auth" in v_data["authorization_url"]
    assert "code_challenge=test_challenge_123" in v_data["authorization_url"]


def test_oauth_callback_jwt_refresh_and_me(client: TestClient) -> None:
    cb_res = client.post(
        "/api/v1/auth/oauth/discord/callback",
        json={"code": "mock_code_enzo"},
    )
    assert cb_res.status_code == 200
    tokens = cb_res.json()
    assert tokens["token_type"] == "Bearer"
    assert "access_token" in tokens
    assert "refresh_token" in tokens
    assert tokens["user"]["username"] == "DiscordUser_enzo"

    jwt_token = tokens["access_token"]
    refresh_token = tokens["refresh_token"]

    # 2. Test authenticated /auth/me with JWT Bearer
    headers = {"Authorization": f"Bearer {jwt_token}"}
    me_res = client.get("/api/v1/auth/me", headers=headers)
    assert me_res.status_code == 200
    assert me_res.json()["username"] == "DiscordUser_enzo"

    # 3. Test token refresh rotation
    ref_res = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_token},
    )
    assert ref_res.status_code == 200
    new_tokens = ref_res.json()
    assert "access_token" in new_tokens
    assert "refresh_token" in new_tokens
    assert new_tokens["refresh_token"] != refresh_token

    # 4. Old refresh token should now be revoked (anti-replay)
    replay_res = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_token},
    )
    assert replay_res.status_code == 401


def test_scoped_api_tokens_and_heart_rate_scope_isolation(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    # 0. Creating token with invalid scope must be rejected
    invalid_scope_res = client.post(
        "/api/v1/auth/tokens",
        headers=auth_headers,
        json={
            "name": "Invalid Scope Token",
            "scopes": ["invalid:scope:name"],
        },
    )
    assert invalid_scope_res.status_code == 400

    # 1. Create a scoped API Token for wearable heart rate
    create_res = client.post(
        "/api/v1/auth/tokens",
        headers=auth_headers,
        json={
            "name": "Wearable Heart Rate Widget",
            "scopes": ["heart_rate:read"],
            "expires_in_days": 90,
        },
    )
    assert create_res.status_code == 201
    token_data = create_res.json()
    raw_pat = token_data["raw_token"]
    assert raw_pat.startswith("paw_pat_")

    pat_headers = {"Authorization": f"Bearer {raw_pat}"}

    # Verify that a regular PAT CANNOT mint new tokens (PAT Escalation Bug fixed!)
    escalate_res = client.post(
        "/api/v1/auth/tokens",
        headers=pat_headers,
        json={
            "name": "Escalated Token",
            "scopes": ["*"],
        },
    )
    assert escalate_res.status_code == 403

    # 2. Verify this heart_rate:read token can identify the user on /auth/me
    me_res = client.get("/api/v1/auth/me", headers=pat_headers)
    assert me_res.status_code == 200

    # 3. Verify it is FORBIDDEN (403) from pushing or pulling Pawsitive diary entries
    pull_res = client.get("/api/v1/sync/entries/pull", headers=pat_headers)
    assert pull_res.status_code == 403
    assert "sync:read" in pull_res.json()["detail"]

    # 4. Create a full Pawsitive Sync token
    sync_tok_res = client.post(
        "/api/v1/auth/tokens",
        headers=auth_headers,
        json={
            "name": "Pawsitive Android App",
            "scopes": ["sync:read", "sync:write", "backup:all"],
            "expires_in_days": 30,
        },
    )
    assert sync_tok_res.status_code == 201
    sync_pat = sync_tok_res.json()["raw_token"]

    # Verify the sync PAT works on /sync/entries/pull
    ok_pull = client.get(
        "/api/v1/sync/entries/pull",
        headers={"Authorization": f"Bearer {sync_pat}"},
    )
    assert ok_pull.status_code == 200


def test_consolidated_intent_based_scopes(client: TestClient, auth_headers: dict[str, str]) -> None:
    # 1. telemetry:write token can push heart rate, but cannot read diary
    res_telem = client.post(
        "/api/v1/auth/tokens",
        headers=auth_headers,
        json={"name": "Smartwatch Ingest", "scopes": ["telemetry:write"]},
    )
    assert res_telem.status_code == 201
    pat_telem = res_telem.json()["raw_token"]
    h_telem = {"Authorization": f"Bearer {pat_telem}"}

    hr_res = client.post(
        "/api/v1/data",
        headers=h_telem,
        json={"data": {"heart_rate": 72.0}, "measured_at": 1700000000000},
    )
    assert hr_res.status_code in (200, 201)

    denied_diary = client.get("/api/v1/sync/entries/pull", headers=h_telem)
    assert denied_diary.status_code == 403

    # 2. diary:sync token can pull diary and access e2ee slots
    res_sync = client.post(
        "/api/v1/auth/tokens",
        headers=auth_headers,
        json={"name": "Mobile Companion", "scopes": ["diary:sync"]},
    )
    assert res_sync.status_code == 201
    pat_sync = res_sync.json()["raw_token"]
    h_sync = {"Authorization": f"Bearer {pat_sync}"}

    sync_pull = client.get("/api/v1/sync/entries/pull", headers=h_sync)
    assert sync_pull.status_code == 200

    e2ee_get = client.get("/api/v1/e2ee/slots", headers=h_sync)
    assert e2ee_get.status_code == 200

    # 3. diary:read token can pull entries, but cannot push
    res_read = client.post(
        "/api/v1/auth/tokens",
        headers=auth_headers,
        json={"name": "Read Only Dashboard", "scopes": ["diary:read"]},
    )
    assert res_read.status_code == 201
    pat_read = res_read.json()["raw_token"]
    h_read = {"Authorization": f"Bearer {pat_read}"}

    ok_read = client.get("/api/v1/sync/entries/pull", headers=h_read)
    assert ok_read.status_code == 200

    denied_push = client.post(
        "/api/v1/sync/entries/push",
        headers=h_read,
        json={"entries": []},
    )
    assert denied_push.status_code == 403
