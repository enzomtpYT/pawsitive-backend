"""Comprehensive Sprint 1 security hardening regression test suite (C1-C4, H1-H8, M1-M9, L1-L2)."""

import base64
import hashlib
import re
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient
from pydantic import ValidationError
from src.core.config import Settings
from src.core.database import get_session_factory
from src.services.auth_service import AuthService
from src.services.storage_service import LocalStorageBackend, S3StorageBackend


def _create_pat(
    client: TestClient,
    auth_headers: dict[str, str],
    name: str,
    scopes: list[str],
) -> tuple[str, str]:
    res = client.post(
        "/api/v1/auth/tokens",
        headers=auth_headers,
        json={"name": name, "scopes": scopes},
    )
    assert res.status_code == 201, res.text
    body = res.json()
    return body["id"], body["raw_token"]


def test_c1_oauth2_refresh_token_cannot_escalate_scopes_or_mint_tokens(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    """C1: Refreshing a narrow OAuth2 grant stays bound to original scopes & non-interactive."""
    # Issue an authorization_code grant with ONLY data:heart_rate:read
    res_code = client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": "narrow-overlay",
            "redirect_uri": "http://localhost:7385/cb",
            "scope": "data:heart_rate:read",
            "state": "st1",
        },
        headers=auth_headers,
        follow_redirects=False,
    )
    assert res_code.status_code == 302
    auth_code = parse_qs(urlparse(res_code.headers["location"]).query)["code"][0]

    res_tok = client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": auth_code,
            "client_id": "narrow-overlay",
            "redirect_uri": "http://localhost:7385/cb",
        },
    )
    assert res_tok.status_code == 200
    assert res_tok.headers.get("cache-control") == "no-store"
    oauth_refresh = res_tok.json()["refresh_token"]

    # Rotate via /oauth2/token refresh_token grant
    res_ref = client.post(
        "/oauth2/token",
        data={"grant_type": "refresh_token", "refresh_token": oauth_refresh},
    )
    assert res_ref.status_code == 200
    refreshed_access = res_ref.json()["access_token"]
    ref_headers = {"Authorization": f"Bearer {refreshed_access}"}

    # Still allowed to read heart rate (412 means authorized, just no samples yet)
    hr_res = client.get("/api/v1/data/heart_rate/latest", headers=ref_headers)
    assert hr_res.status_code == 412

    # MUST NOT be able to pull diary entries, create PATs, or approve watch pairing
    assert client.get("/api/v1/sync/entries/pull", headers=ref_headers).status_code == 403
    assert (
        client.post(
            "/api/v1/auth/tokens",
            headers=ref_headers,
            json={"name": "Escalate", "scopes": ["*"]},
        ).status_code
        == 403
    )

    pair_init = client.post("/api/v1/watch/pair/init").json()
    assert (
        client.post(
            "/api/v1/watch/pair/approve",
            headers=ref_headers,
            json={"code": pair_init["code"], "device_name": "Evil Watch"},
        ).status_code
        == 403
    )


async def test_c2_unverified_oauth_email_does_not_auto_link() -> None:
    """C2: Unverified provider email claims must never hijack an existing user by email."""
    factory = get_session_factory()
    async with factory() as db:
        victim = await AuthService.upsert_oauth_user(
            db=db,
            provider="google",
            provider_user_id="google-victim-1",
            email="victim@example.com",
            username="Victim",
            avatar_url=None,
            email_verified=True,
        )
        attacker = await AuthService.upsert_oauth_user(
            db=db,
            provider="discord",
            provider_user_id="discord-attacker-2",
            email="victim@example.com",
            username="Attacker",
            avatar_url=None,
            email_verified=False,
        )
        assert attacker.id != victim.id
        assert attacker.email is None

        # A verified secondary provider for the same email DOES link cleanly
        linked = await AuthService.upsert_oauth_user(
            db=db,
            provider="voidauth",
            provider_user_id="oidc-victim-1",
            email="victim@example.com",
            username="VictimOIDC",
            avatar_url=None,
            email_verified=True,
        )
        assert linked.id == victim.id


def test_c3_watch_pair_approve_requires_token_minting_and_scope_subset(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    """C3: Low-privilege PATs cannot approve watch pairing to mint wearable telemetry PATs."""
    pair_code = client.post("/api/v1/watch/pair/init").json()["code"]

    _, diary_read_pat = _create_pat(client, auth_headers, "Diary Read", ["diary:read"])
    res_diary = client.post(
        "/api/v1/watch/pair/approve",
        headers={"Authorization": f"Bearer {diary_read_pat}"},
        json={"code": pair_code, "device_name": "Hijack"},
    )
    assert res_diary.status_code == 403

    _, manage_only_pat = _create_pat(client, auth_headers, "Manage Only", ["tokens:manage"])
    res_manage = client.post(
        "/api/v1/watch/pair/approve",
        headers={"Authorization": f"Bearer {manage_only_pat}"},
        json={"code": pair_code, "device_name": "Hijack2"},
    )
    assert res_manage.status_code == 403

    # Interactive JWT succeeds
    res_ok = client.post(
        "/api/v1/watch/pair/approve",
        headers=auth_headers,
        json={"code": pair_code, "device_name": "My Watch"},
    )
    assert res_ok.status_code == 200


def test_c4_refresh_api_token_enforces_caller_scope_subset(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    """C4: A tokens:manage-only PAT cannot rotate a higher-privilege '*' admin PAT."""
    admin_id, _ = _create_pat(client, auth_headers, "Admin PAT", ["*"])
    _, manage_pat = _create_pat(client, auth_headers, "Manager PAT", ["tokens:manage"])

    res = client.post(
        f"/api/v1/auth/tokens/{admin_id}/refresh",
        headers={"Authorization": f"Bearer {manage_pat}"},
        json={"expires_in_days": 30},
    )
    assert res.status_code == 403

    # Interactive JWT CAN refresh the admin PAT
    res_ok = client.post(
        f"/api/v1/auth/tokens/{admin_id}/refresh",
        headers=auth_headers,
        json={"expires_in_days": 30},
    )
    assert res_ok.status_code == 200
    assert res_ok.json()["raw_token"].startswith("paw_pat_")


def test_h1_and_h11_production_security_validator() -> None:
    """H1 & H11: Production refuses mock auth, weak JWT secret, default Postgres & MinIO creds."""
    strong_secret = "a" * 64
    strong_db = "postgresql+asyncpg://paws:strongpass123@db:5432/pawsitive"

    with pytest.raises(ValidationError, match="ALLOW_MOCK_AUTH"):
        Settings(
            environment="production",
            allow_mock_auth=True,
            jwt_secret_key=strong_secret,
            database_url=strong_db,
        )

    with pytest.raises(ValidationError, match="PostgreSQL"):
        Settings(
            environment="production",
            allow_mock_auth=False,
            jwt_secret_key=strong_secret,
            database_url="postgresql+asyncpg://postgres:postgres@db:5432/pawsitive",
        )

    with pytest.raises(ValidationError, match="S3_ACCESS_KEY"):
        Settings(
            environment="production",
            allow_mock_auth=False,
            jwt_secret_key=strong_secret,
            database_url=strong_db,
            storage_backend="s3",
            s3_access_key="minioadmin",
            s3_secret_key="minioadmin",
        )

    ok = Settings(
        environment="production",
        allow_mock_auth=False,
        jwt_secret_key=strong_secret,
        database_url=strong_db,
        storage_backend="s3",
        s3_access_key="custom-key",
        s3_secret_key="custom-secret-key",
    )
    assert ok.environment == "production"


def test_h2_e2ee_slot_hardening(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    """H2: Protect phrase regardless of wrap_type, guard state disable/delete & slot regex."""
    # Reject invalid slot names
    bad_slot = client.put(
        "/api/v1/e2ee/slots",
        headers=auth_headers,
        json={"slots": [{"slot": "../evil", "wrap_type": "device", "data": {}}]},
    )
    assert bad_slot.status_code == 422

    # Seed state=True and phrase
    seed = client.put(
        "/api/v1/e2ee/slots",
        headers=auth_headers,
        json={
            "slots": [
                {"slot": "state", "wrap_type": "state", "data": {"enabled": True}},
                {"slot": "phrase", "wrap_type": "passphrase", "data": {"k": "v1"}},
            ]
        },
    )
    assert seed.status_code == 200

    # Overwriting phrase with different wrap_type without force_reset -> 409
    bypass_attempt = client.put(
        "/api/v1/e2ee/slots",
        headers=auth_headers,
        json={"slots": [{"slot": "phrase", "wrap_type": "device", "data": {"k": "hijack"}}]},
    )
    assert bypass_attempt.status_code == 409

    # Create a diary:sync PAT -> cannot force_reset phrase, disable state, or delete phrase/state
    _, sync_pat = _create_pat(client, auth_headers, "Sync PAT", ["diary:sync"])
    pat_headers = {"Authorization": f"Bearer {sync_pat}"}

    assert (
        client.put(
            "/api/v1/e2ee/slots?force_reset=true",
            headers=pat_headers,
            json={"slots": [{"slot": "phrase", "wrap_type": "passphrase", "data": {"k": "pat"}}]},
        ).status_code
        == 403
    )
    assert (
        client.put(
            "/api/v1/e2ee/slots?force_reset=true",
            headers=pat_headers,
            json={"slots": [{"slot": "state", "wrap_type": "state", "data": {"enabled": False}}]},
        ).status_code
        == 403
    )
    assert client.delete("/api/v1/e2ee/slots/phrase", headers=auth_headers).status_code == 409
    assert (
        client.delete("/api/v1/e2ee/slots/phrase?force_reset=true", headers=pat_headers).status_code
        == 403
    )

    # Interactive JWT + force_reset=true succeeds
    assert (
        client.put(
            "/api/v1/e2ee/slots?force_reset=true",
            headers=auth_headers,
            json={"slots": [{"slot": "state", "wrap_type": "state", "data": {"enabled": False}}]},
        ).status_code
        == 200
    )
    assert (
        client.delete(
            "/api/v1/e2ee/slots/phrase?force_reset=true", headers=auth_headers
        ).status_code
        == 200
    )


def test_h3_media_magic_bytes_paw1_exif_stripping_and_headers(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    """H3: Verify magic bytes, accept PAW1 E2EE blobs, strip EXIF/GPS, set download headers."""
    # 1. Spoofed MIME with HTML payload rejected
    spoof = client.post(
        "/api/v1/media/photos",
        headers=auth_headers,
        files={"file": ("evil.jpg", b"<html><script>alert(1)</script></html>", "image/jpeg")},
    )
    assert spoof.status_code == 415

    # 2. Valid PAW1 encrypted blob accepted via application/octet-stream
    paw1_blob = b"PAW1" + b"\x01" * 12 + b"\x02" * 16 + b"encrypted_ciphertext"
    up_enc = client.post(
        "/api/v1/media/photos",
        headers=auth_headers,
        files={"file": ("secret.paw1", paw1_blob, "application/octet-stream")},
    )
    assert up_enc.status_code == 201
    enc_id = up_enc.json()["id"]
    dl_enc = client.get(f"/api/v1/media/photos/{enc_id}", headers=auth_headers)
    assert dl_enc.status_code == 200
    assert dl_enc.content == paw1_blob
    assert dl_enc.headers["x-content-type-options"] == "nosniff"
    assert dl_enc.headers["content-security-policy"] == "sandbox"

    # 3. Truncated PAW1 rejected
    bad_paw1 = client.post(
        "/api/v1/media/photos",
        headers=auth_headers,
        files={"file": ("short.paw1", b"PAW1short", "application/octet-stream")},
    )
    assert bad_paw1.status_code == 415

    # 4. JPEG with APP1 EXIF/GPS segment is stripped cleanly
    exif_payload = b"Exif\x00\x00GPS_SECRET_COORDS"
    app1 = b"\xff\xe1" + (len(exif_payload) + 2).to_bytes(2, "big") + exif_payload
    sos = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00scanbytes\xff\xd9"
    jpeg_with_exif = b"\xff\xd8" + app1 + sos
    up_jpg = client.post(
        "/api/v1/media/photos",
        headers=auth_headers,
        files={"file": ("gps.jpg", jpeg_with_exif, "image/jpeg")},
    )
    assert up_jpg.status_code == 201
    dl_jpg = client.get(f"/api/v1/media/photos/{up_jpg.json()['id']}", headers=auth_headers)
    assert dl_jpg.status_code == 200
    assert b"GPS_SECRET_COORDS" not in dl_jpg.content
    assert dl_jpg.content.startswith(b"\xff\xd8\xff\xda")

    # 5. PNG with tEXt and eXIf chunks has them stripped
    def _png_chunk(ctype: bytes, data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + ctype + data + b"\x00\x00\x00\x00"

    png_with_meta = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", b"\x00" * 13)
        + _png_chunk(b"eXIf", b"GPS_LAT_LON")
        + _png_chunk(b"tEXt", b"Author\x00Secret")
        + _png_chunk(b"IDAT", b"imgdata")
        + _png_chunk(b"IEND", b"")
    )
    up_png = client.post(
        "/api/v1/media/photos",
        headers=auth_headers,
        files={"file": ("meta.png", png_with_meta, "image/png")},
    )
    assert up_png.status_code == 201
    dl_png = client.get(f"/api/v1/media/photos/{up_png.json()['id']}", headers=auth_headers)
    assert b"GPS_LAT_LON" not in dl_png.content
    assert b"Author\x00Secret" not in dl_png.content
    assert b"IDAT" in dl_png.content


def test_h4_watch_pairing_rate_limit(client: TestClient) -> None:
    """H4: /watch/pair/init is rate-limited per IP to prevent code-table exhaustion."""
    for _ in range(10):
        r = client.post("/api/v1/watch/pair/init")
        assert r.status_code == 200
    r_limited = client.post("/api/v1/watch/pair/init")
    assert r_limited.status_code == 429


def test_h5_oauth_state_redirect_allowlist_csrf_consent_and_pkce(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    """H5: Enforce state verification, redirect_uri allowlist, POST+CSRF consent, and PKCE."""
    # 1. Unauthorized redirect_uri rejected
    bad_redir = client.get(
        "/api/v1/auth/oauth/discord/authorize",
        params={"redirect_uri": "https://evil.attacker.invalid/steal"},
    )
    assert bad_redir.status_code == 400

    bad_srv_redir = client.get(
        "/oauth2/authorize",
        params={"response_type": "code", "redirect_uri": "https://evil.attacker.invalid/cb"},
    )
    assert bad_srv_redir.status_code == 400

    # 2. Tampered state rejected on OAuth callback
    bad_state = client.post(
        "/api/v1/auth/oauth/discord/callback",
        json={"code": "mock_code_csrf", "state": "forged_state_token"},
    )
    assert bad_state.status_code == 400

    # 3. Valid server-issued state accepted on callback
    authz = client.get("/api/v1/auth/oauth/discord/authorize").json()
    good_cb = client.post(
        "/api/v1/auth/oauth/discord/callback",
        json={"code": "mock_code_csrf_ok", "state": authz["state"]},
    )
    assert good_cb.status_code == 200

    # 4. GET /oauth2/authorize ignores ?access_token= and returns POST+CSRF form (no JS token leak)
    consent = client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": "pkce-app",
            "redirect_uri": "http://localhost:7385/cb",
            "scope": "data:heart_rate:read",
            "state": "pkce-st",
            "access_token": "should_be_ignored",
        },
        follow_redirects=False,
    )
    assert consent.status_code == 200
    assert 'method="post"' in consent.text
    assert "url.searchParams.set" not in consent.text
    csrf_match = re.search(r'name="csrf_token" value="([^"]+)"', consent.text)
    assert csrf_match is not None
    csrf_token = csrf_match.group(1)

    # POST consent with wrong CSRF fails with 403
    bad_post = client.post(
        "/oauth2/authorize",
        data={
            "csrf_token": "invalid_csrf",
            "response_type": "code",
            "client_id": "pkce-app",
            "redirect_uri": "http://localhost:7385/cb",
            "scope": "data:heart_rate:read",
            "state": "pkce-st",
        },
        headers=auth_headers,
        follow_redirects=False,
    )
    assert bad_post.status_code == 403

    # POST consent with valid CSRF + PKCE S256 succeeds
    verifier = "a" * 64
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .decode("ascii")
        .rstrip("=")
    )
    consent_pkce = client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": "pkce-app",
            "redirect_uri": "http://localhost:7385/cb",
            "scope": "data:heart_rate:read",
            "state": "pkce-st",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    csrf_match2 = re.search(r'name="csrf_token" value="([^"]+)"', consent_pkce.text)
    assert csrf_match2 is not None
    ok_post = client.post(
        "/oauth2/authorize",
        data={
            "csrf_token": csrf_match2.group(1),
            "response_type": "code",
            "client_id": "pkce-app",
            "redirect_uri": "http://localhost:7385/cb",
            "scope": "data:heart_rate:read",
            "state": "pkce-st",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        headers=auth_headers,
        follow_redirects=False,
    )
    assert ok_post.status_code == 302
    code = parse_qs(urlparse(ok_post.headers["location"]).query)["code"][0]

    # Wrong client_id / wrong redirect_uri / wrong PKCE verifier all fail with 400
    assert (
        client.post(
            "/oauth2/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "client_id": "wrong-client",
                "redirect_uri": "http://localhost:7385/cb",
                "code_verifier": verifier,
            },
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/oauth2/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "client_id": "pkce-app",
                "redirect_uri": "http://localhost:7385/wrong",
                "code_verifier": verifier,
            },
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/oauth2/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "client_id": "pkce-app",
                "redirect_uri": "http://localhost:7385/cb",
                "code_verifier": "b" * 64,
            },
        ).status_code
        == 400
    )
    # Correct client_id + redirect_uri + PKCE verifier succeeds
    ok_tok = client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": "pkce-app",
            "redirect_uri": "http://localhost:7385/cb",
            "code_verifier": verifier,
        },
    )
    assert ok_tok.status_code == 200
    _ = csrf_token


def test_h6_session_bridge_rejects_malicious_session_ids(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    """H6: Strict session_id regex prevents URL/topic injection."""
    for bad_id in ("../admin", "abc?token=leak", "sess;drop", "a" * 65):
        res = client.post(
            "/api/v1/data/session_bridge/start",
            headers=auth_headers,
            json={"session_id": bad_id},
        )
        assert res.status_code == 400


def test_h8_httponly_cookie_session_refresh_and_logout(client: TestClient) -> None:
    """H8: Web login sets HttpOnly cookies, auths /me, rotates /refresh, and clears on /logout."""
    cb = client.post("/api/v1/auth/oauth/discord/callback", json={"code": "mock_code_cookieuser"})
    assert cb.status_code == 200
    set_cookie_headers = cb.headers.get_list("set-cookie")
    joined = "\n".join(set_cookie_headers).lower()
    assert "pawsitive_access_token=" in joined
    assert "pawsitive_refresh_token=" in joined
    assert "httponly" in joined
    assert "samesite=lax" in joined

    # Cookie-only /me without Authorization header
    me_res = client.get("/api/v1/auth/me")
    assert me_res.status_code == 200
    assert me_res.json()["username"] == "DiscordUser_cookieuser"

    # Cookie-only /refresh with empty body rotates refresh token
    ref_res = client.post("/api/v1/auth/refresh", json={})
    assert ref_res.status_code == 200
    rotated_refresh = ref_res.json()["refresh_token"]

    # Logout clears cookies and revokes the DB refresh token
    logout_res = client.post("/api/v1/auth/logout")
    assert logout_res.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401
    assert (
        client.post("/api/v1/auth/refresh", json={"refresh_token": rotated_refresh}).status_code
        == 401
    )


def test_medium_and_low_hardening_fixes(
    client: TestClient,
    auth_headers: dict[str, str],
    tmp_path: Path,
) -> None:
    """Covers M1-M9 and L1-L2: scopes, query token restriction, headers, BPM, dates, storage."""
    # M1: /auth/me requires profile:read; telemetry:write-only PAT is rejected
    _, write_only_pat = _create_pat(client, auth_headers, "HR Write Only", ["telemetry:write"])
    assert (
        client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {write_only_pat}"},
        ).status_code
        == 403
    )

    # M1: diary:read PAT can read /media/photos and /settings/*
    _, diary_read_pat = _create_pat(client, auth_headers, "Diary Read", ["diary:read"])
    dr_headers = {"Authorization": f"Bearer {diary_read_pat}"}
    assert client.get("/api/v1/media/photos", headers=dr_headers).status_code == 200
    assert client.get("/api/v1/settings", headers=dr_headers).status_code == 200
    assert client.get("/api/v1/settings/categories", headers=dr_headers).status_code == 200

    # M2: ?access_token= rejected on non-telemetry routes (clear cookies first!)
    client.cookies.clear()
    _, sync_pat = _create_pat(client, auth_headers, "Sync PAT", ["diary:sync"])
    assert client.get(f"/api/v1/sync/entries/pull?access_token={sync_pat}").status_code == 401
    assert client.get(f"/api/v1/e2ee/slots?access_token={sync_pat}").status_code == 401

    # Security headers middleware
    health_res = client.get("/health")
    assert health_res.headers["x-content-type-options"] == "nosniff"
    assert health_res.headers["x-frame-options"] == "DENY"
    assert health_res.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    api_res = client.get("/api/v1/settings", headers=dr_headers)
    assert api_res.headers["cache-control"] == "no-store"

    # BPM out of 1..300 rejected on HTTP POST /data
    assert (
        client.post(
            "/api/v1/data",
            headers=auth_headers,
            json={"measured_at": 1700000000000, "data": {"heart_rate": 500}},
        ).status_code
        == 422
    )

    # Real ISO calendar date validation rejects impossible dates
    bad_date = client.post(
        "/api/v1/sync/entries/push",
        headers=auth_headers,
        json={"entries": [{"id": "e1", "date": "2026-02-31", "score": 3}]},
    )
    assert bad_date.status_code == 422

    # Backup import rejects malformed Content-Length
    bad_cl = client.post(
        "/api/v1/backup/import",
        headers={**auth_headers, "Content-Length": "not-a-number"},
        content=b"{}",
    )
    assert bad_cl.status_code == 400

    # LocalStorageBackend blocks sibling-prefix path traversal
    storage = LocalStorageBackend(tmp_path / "media")
    with pytest.raises(ValueError, match="traversal"):
        storage.get_object("../media_evil/secret.jpg")

    # S3StorageBackend maps botocore ClientError NoSuchKey to FileNotFoundError
    class _MissingS3:
        def get_object(self, **_kwargs: str) -> None:
            raise ClientError(
                {"Error": {"Code": "NoSuchKey", "Message": "Not found"}},
                "GetObject",
            )

    s3 = S3StorageBackend(
        endpoint_url=None,
        access_key="k",
        secret_key="s",
        bucket_name="b",
        region="us-east-1",
        s3_client=_MissingS3(),
    )
    with pytest.raises(FileNotFoundError):
        s3.get_object("missing.jpg")


def test_websocket_hardening_and_webp_exif_stripping(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    """Verify WS v2 types, Sec-WebSocket-Protocol echo, WS v1 BPM bounds, and WebP EXIF strip."""
    from starlette.websockets import WebSocketDisconnect

    _, ws_pat = _create_pat(
        client, auth_headers, "WS Sec PAT", ["telemetry:read", "telemetry:write"]
    )

    # 1. WS v2 rejects unknown/empty valid_types
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect(
            f"/api/v2/data/real_time?access_token={ws_pat}&types=unknown_type"
        ),
    ):
        pass

    # 2. WS v1 echoes Sec-WebSocket-Protocol and rejects out-of-range BPM
    with client.websocket_connect(
        "/api/v1/data/real_time",
        subprotocols=[ws_pat],
    ) as ws:
        ws.send_json({"data": {"heart_rate": 999}, "measured_at": 1700000000000})
        err_msg = ws.receive_json()
        assert err_msg["status"] == "error"

    # 3. WebP with EXIF chunk has EXIF stripped and VP8X EXIF bit cleared
    vp8x_payload = bytes([0x08]) + b"\x00" * 9  # bit 3 = EXIF present
    exif_payload = b"GPS_WEBP_SECRET!"
    vp8_payload = b"\x00\x01\x02\x03"
    webp_body = (
        b"WEBP"
        + b"VP8X"
        + len(vp8x_payload).to_bytes(4, "little")
        + vp8x_payload
        + b"EXIF"
        + len(exif_payload).to_bytes(4, "little")
        + exif_payload
        + b"VP8 "
        + len(vp8_payload).to_bytes(4, "little")
        + vp8_payload
    )
    webp_bytes = b"RIFF" + len(webp_body).to_bytes(4, "little") + webp_body
    up = client.post(
        "/api/v1/media/photos",
        headers=auth_headers,
        files={"file": ("photo.webp", webp_bytes, "image/webp")},
    )
    assert up.status_code == 201
    dl = client.get(f"/api/v1/media/photos/{up.json()['id']}", headers=auth_headers)
    assert dl.status_code == 200
    assert b"GPS_WEBP_SECRET!" not in dl.content
    assert b"EXIF" not in dl.content
    assert dl.content.startswith(b"RIFF")
    assert dl.content[8:12] == b"WEBP"
