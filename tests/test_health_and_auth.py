from fastapi.testclient import TestClient


def test_health_endpoints(client: TestClient) -> None:
    for path in ("/", "/health"):
        res = client.get(path)
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "healthy"
        assert "unified_state_sync" in data["features"]
        assert "heart_rate_scope_ready" in data["features"]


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
    assert "auth.enzomtp.party/oidc/auth" in v_data["authorization_url"]
    assert "code_challenge=test_challenge_123" in v_data["authorization_url"]


def test_oauth_callback_jwt_refresh_and_me(client: TestClient) -> None:
    cb_res = client.post(
        "/api/v1/auth/oauth/discord/callback",
        json={"code": "mock_code_enzo"},
    )
    assert cb_res.status_code == 200
    tokens = cb_res.json()
    assert tokens["token_type"] == "Bearer"
    assert tokens["user"]["username"] == "DiscordUser_enzo"

    access_token = tokens["access_token"]
    refresh_token = tokens["refresh_token"]

    me_res = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert me_res.status_code == 200
    assert me_res.json()["id"] == tokens["user"]["id"]

    # Refresh token flow with single-use rotation
    ref_res = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_token},
    )
    assert ref_res.status_code == 200
    ref_data = ref_res.json()
    assert "access_token" in ref_data
    assert "refresh_token" in ref_data
    new_refresh_token = ref_data["refresh_token"]

    # Using the new rotated refresh token succeeds and issues another fresh token
    second_ref = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": new_refresh_token},
    )
    assert second_ref.status_code == 200
    third_refresh_token = second_ref.json()["refresh_token"]

    # Re-using any already-used refresh_token fails and triggers family invalidation
    reuse_res = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_token},
    )
    assert reuse_res.status_code == 401

    # Because reuse was detected, even third_refresh_token is now revoked (family invalidation)
    invalidated_res = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": third_refresh_token},
    )
    assert invalidated_res.status_code == 401


def test_scoped_api_tokens_and_heart_rate_scope_isolation(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    # 1. Create a token scoped ONLY for wearable heart-rate reading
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
    token_id = token_data["id"]
    assert raw_pat.startswith("paw_pat_")

    pat_headers = {"Authorization": f"Bearer {raw_pat}"}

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
        },
    )
    assert sync_tok_res.status_code == 201
    sync_pat = sync_tok_res.json()["raw_token"]
    sync_pat_id = sync_tok_res.json()["id"]

    # Verify the sync PAT works on /sync/entries/pull
    ok_pull = client.get(
        "/api/v1/sync/entries/pull",
        headers={"Authorization": f"Bearer {sync_pat}"},
    )
    assert ok_pull.status_code == 200

    # 5. List tokens
    list_res = client.get("/api/v1/auth/tokens", headers=auth_headers)
    assert list_res.status_code == 200
    assert len(list_res.json()) == 2

    # 6. Revoke the sync PAT and verify it immediately returns 401
    del_res = client.delete(f"/api/v1/auth/tokens/{sync_pat_id}", headers=auth_headers)
    assert del_res.status_code == 204

    revoked_pull = client.get(
        "/api/v1/sync/entries/pull",
        headers={"Authorization": f"Bearer {sync_pat}"},
    )
    assert revoked_pull.status_code == 401

    # Clean up first token
    del_res_2 = client.delete(f"/api/v1/auth/tokens/{token_id}", headers=auth_headers)
    assert del_res_2.status_code == 204
