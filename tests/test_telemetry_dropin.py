import asyncio
import re
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update
from src.core.config import get_settings
from src.core.database import get_session_factory
from src.core.security import create_access_token, hash_api_token, now_ms
from src.models.user import ApiToken, OAuthDeviceCode
from starlette.testclient import WebSocketDenialResponse


def _create_pat(
    client: TestClient,
    auth_headers: dict[str, str],
    name: str,
    scopes: list[str],
) -> str:
    res = client.post(
        "/api/v1/auth/tokens",
        headers=auth_headers,
        json={"name": name, "scopes": scopes},
    )
    assert res.status_code == 201
    return str(res.json()["raw_token"])


def _extract_csrf_token(html_body: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html_body)
    assert match is not None
    return match.group(1)


def test_oauth2_implicit_ttl_scope_fragment_and_env_override(
    client: TestClient,
    auth_headers: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Default TTL is 1 year (31536000s) and granted scopes are echoed comma-separated in fragment
    res = client.get(
        "/oauth2/authorize",
        params={
            "response_type": "token",
            "client_id": "desktop-telemetry",
            "redirect_uri": "http://localhost:7385/callback",
            "scope": "data:heart_rate:read,data:statistics:read",
            "state": "st_implicit_1",
        },
        headers=auth_headers,
        follow_redirects=False,
    )
    assert res.status_code == 302
    loc = res.headers["location"]
    assert loc.startswith("http://localhost:7385/callback#")
    frag = parse_qs(urlparse(loc).fragment)
    assert frag["token_type"] == ["bearer"]
    assert frag["expires_in"] == ["31536000"]
    assert frag["scope"] == ["data:heart_rate:read,data:statistics:read"]
    assert frag["state"] == ["st_implicit_1"]
    issued_pat = frag["access_token"][0]
    assert issued_pat.startswith("paw_pat_")

    val = client.get(f"/api/v1/token/validate?access_token={issued_pat}")
    assert val.status_code == 200
    assert val.json()["expires_in"] > 31530000

    # Custom OAUTH2_IMPLICIT_TOKEN_TTL_SECONDS env override
    monkeypatch.setenv("OAUTH2_IMPLICIT_TOKEN_TTL_SECONDS", "7200")
    get_settings.cache_clear()
    try:
        res_custom = client.get(
            "/oauth2/authorize",
            params={
                "response_type": "token",
                "client_id": "desktop-telemetry",
                "redirect_uri": "http://localhost:7385/callback",
                "scope": "data:heart_rate:read",
            },
            headers=auth_headers,
            follow_redirects=False,
        )
        assert res_custom.status_code == 302
        frag_custom = parse_qs(urlparse(res_custom.headers["location"]).fragment)
        assert frag_custom["expires_in"] == ["7200"]
        assert frag_custom["scope"] == ["data:heart_rate:read"]
        custom_pat = frag_custom["access_token"][0]
        val_custom = client.get(f"/api/v1/token/validate?access_token={custom_pat}")
        assert val_custom.status_code == 200
        assert 7000 <= val_custom.json()["expires_in"] <= 7200
    finally:
        monkeypatch.delenv("OAUTH2_IMPLICIT_TOKEN_TTL_SECONDS", raising=False)
        get_settings.cache_clear()


def test_oauth2_response_mode_web_page_and_csp_external_script(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    # 1. External CSP-safe script asset is served with JavaScript content type
    js_res = client.get("/oauth2/assets/oauth-ui.js")
    assert js_res.status_code == 200
    assert "javascript" in js_res.headers["content-type"]
    assert "data-copy-target" in js_res.text
    assert "navigator.clipboard" in js_res.text

    # 2. Direct Bearer GET with response_mode=web_page returns 200 HTML page (no 302)
    direct_res = client.get(
        "/oauth2/authorize",
        params={
            "response_type": "token",
            "response_mode": "web_page",
            "client_id": "desktop-copy-app",
            "scope": "data:heart_rate:read",
        },
        headers=auth_headers,
        follow_redirects=False,
    )
    assert direct_res.status_code == 200
    assert "Authorization Complete" in direct_res.text
    assert 'data-copy-target="issued-token"' in direct_res.text
    assert 'src="/oauth2/assets/oauth-ui.js"' in direct_res.text
    assert "onclick=" not in direct_res.text
    tok_match = re.search(r'id="issued-token"[^>]*value="(paw_pat_[^"]+)"', direct_res.text)
    assert tok_match is not None
    assert (
        client.get(f"/api/v1/token/validate?access_token={tok_match.group(1)}").status_code == 200
    )

    # 3. Interactive POST consent with response_mode=web_page and empty redirect_uri
    get_form = client.get(
        "/oauth2/authorize",
        params={
            "response_type": "token",
            "response_mode": "web_page",
            "client_id": "desktop-copy-app",
            "redirect_uri": "",
            "scope": "data:heart_rate:read",
        },
        follow_redirects=False,
    )
    assert get_form.status_code == 200
    csrf_tok = _extract_csrf_token(get_form.text)

    # Tampering response_mode across CSRF fails with 403
    tampered = client.post(
        "/oauth2/authorize",
        data={
            "csrf_token": csrf_tok,
            "response_type": "token",
            "response_mode": "fragment",
            "client_id": "desktop-copy-app",
            "redirect_uri": "http://localhost:7385/",
            "scope": "data:heart_rate:read",
        },
        headers=auth_headers,
        follow_redirects=False,
    )
    assert tampered.status_code == 403

    # Valid POST consent renders copyable token HTML page
    post_ok = client.post(
        "/oauth2/authorize",
        data={
            "csrf_token": csrf_tok,
            "response_type": "token",
            "response_mode": "web_page",
            "client_id": "desktop-copy-app",
            "redirect_uri": "",
            "scope": "data:heart_rate:read",
        },
        headers=auth_headers,
        follow_redirects=False,
    )
    assert post_ok.status_code == 200
    assert 'data-copy-target="issued-token"' in post_ok.text
    assert "paw_pat_" in post_ok.text

    # 4. response_mode=web_page accepts non-allowlisted redirect_uri (never redirects),
    # while response_mode=fragment still blocks it with HTTP 400
    external_ui_redirect = "https://telemetry.example.test/ui/integrations"
    web_page_ext = client.get(
        "/oauth2/authorize",
        params={
            "response_type": "token",
            "response_mode": "web_page",
            "client_id": "desktop-copy-app",
            "redirect_uri": external_ui_redirect,
            "scope": "data:heart_rate:read",
        },
        headers=auth_headers,
        follow_redirects=False,
    )
    assert web_page_ext.status_code == 200
    assert "Authorization Complete" in web_page_ext.text
    assert "paw_pat_" in web_page_ext.text

    web_page_ext_form = client.get(
        "/oauth2/authorize",
        params={
            "response_type": "token",
            "response_mode": "web_page",
            "client_id": "desktop-copy-app",
            "redirect_uri": external_ui_redirect,
            "scope": "data:heart_rate:read",
        },
        follow_redirects=False,
    )
    assert web_page_ext_form.status_code == 200
    ext_csrf = _extract_csrf_token(web_page_ext_form.text)
    web_page_ext_post = client.post(
        "/oauth2/authorize",
        data={
            "csrf_token": ext_csrf,
            "response_type": "token",
            "response_mode": "web_page",
            "client_id": "desktop-copy-app",
            "redirect_uri": external_ui_redirect,
            "scope": "data:heart_rate:read",
        },
        headers=auth_headers,
        follow_redirects=False,
    )
    assert web_page_ext_post.status_code == 200
    assert "paw_pat_" in web_page_ext_post.text

    frag_ext_blocked = client.get(
        "/oauth2/authorize",
        params={
            "response_type": "token",
            "response_mode": "fragment",
            "client_id": "desktop-copy-app",
            "redirect_uri": external_ui_redirect,
            "scope": "data:heart_rate:read",
        },
        headers=auth_headers,
        follow_redirects=False,
    )
    assert frag_ext_blocked.status_code == 400


def test_oauth2_consent_session_cookie_and_no_privilege_escalation(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    read_pat = _create_pat(client, auth_headers, "Read Only PAT", ["telemetry:read"])
    client.cookies.clear()

    # 1. Initial consent page shows PAT input + remember_session checkbox
    page1 = client.get(
        "/oauth2/authorize",
        params={
            "response_type": "token",
            "client_id": "client-one",
            "redirect_uri": "http://localhost:7385/",
            "scope": "data:heart_rate:read",
        },
    )
    assert page1.status_code == 200
    assert 'name="remember_session"' in page1.text
    csrf1 = _extract_csrf_token(page1.text)

    # 2. Submit pasted PAT with remember_session=1 -> sets HttpOnly consent session cookie
    post1 = client.post(
        "/oauth2/authorize",
        data={
            "csrf_token": csrf1,
            "response_type": "token",
            "response_mode": "fragment",
            "client_id": "client-one",
            "redirect_uri": "http://localhost:7385/",
            "scope": "data:heart_rate:read",
            "token": read_pat,
            "remember_session": "1",
        },
        follow_redirects=False,
    )
    assert post1.status_code == 302
    set_cookie_header = post1.headers.get("set-cookie", "")
    assert "pawsitive_oauth2_session=" in set_cookie_header
    assert "HttpOnly" in set_cookie_header

    consent_cookie_val = client.cookies.get("pawsitive_oauth2_session")
    assert consent_cookie_val is not None

    # 3. Subsequent consent page recognizes browser session (1-click approval, no token needed)
    page2 = client.get(
        "/oauth2/authorize",
        params={
            "response_type": "token",
            "client_id": "client-two",
            "redirect_uri": "http://localhost:7385/",
            "scope": "data:heart_rate:read",
        },
    )
    assert page2.status_code == 200
    assert "Signed in via active browser session" in page2.text
    csrf2 = _extract_csrf_token(page2.text)

    post2 = client.post(
        "/oauth2/authorize",
        data={
            "csrf_token": csrf2,
            "response_type": "token",
            "response_mode": "fragment",
            "client_id": "client-two",
            "redirect_uri": "http://localhost:7385/",
            "scope": "data:heart_rate:read",
        },
        follow_redirects=False,
    )
    assert post2.status_code == 302
    frag2 = parse_qs(urlparse(post2.headers["location"]).fragment)
    assert frag2["access_token"][0].startswith("paw_pat_")

    # 4. Privilege escalation check: consent cookie JWT MUST be rejected by diary/admin APIs
    sync_attempt = client.get(
        "/api/v1/sync/entries/pull",
        headers={"Authorization": f"Bearer {consent_cookie_val}"},
    )
    assert sync_attempt.status_code == 401
    assert sync_attempt.json()["error_code"] == "7005"

    # 5. Scope bound check: read-only consent cookie CANNOT mint write scopes
    page3 = client.get(
        "/oauth2/authorize",
        params={
            "response_type": "token",
            "client_id": "writer-app",
            "redirect_uri": "http://localhost:7385/",
            "scope": "data:heart_rate:write",
        },
    )
    csrf3 = _extract_csrf_token(page3.text)
    post3 = client.post(
        "/oauth2/authorize",
        data={
            "csrf_token": csrf3,
            "response_type": "token",
            "response_mode": "fragment",
            "client_id": "writer-app",
            "redirect_uri": "http://localhost:7385/",
            "scope": "data:heart_rate:write",
        },
        follow_redirects=False,
    )
    assert post3.status_code == 400


def test_redirect_uri_custom_deeplinks_and_dangerous_scheme_blocking(
    client: TestClient,
    auth_headers: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allowed_uris = [
        "http://localhost:7385/callback",
        "http://127.0.0.1:8123/cb",
        "pawsitive://callback",
        "myapp://oauth/callback",
        "com.example.desktop:/oauth2redirect",
    ]
    for uri in allowed_uris:
        res = client.get(
            "/oauth2/authorize",
            params={
                "response_type": "token",
                "client_id": "deeplink-app",
                "redirect_uri": uri,
                "scope": "data:heart_rate:read",
            },
            headers=auth_headers,
            follow_redirects=False,
        )
        assert res.status_code == 302, f"Expected allowed redirect_uri: {uri}"
        assert res.headers["location"].startswith(f"{uri}#")

    blocked_uris = [
        "https://evil.attacker.invalid/steal",
        "http://untrusted.example.com/cb",
        r"http://evil.com\@localhost/cb",
        "http://user@localhost/cb",
        "http://user:pass@localhost:7385/cb",
        "http://localhost:7385/cb#frag",
        "javascript:alert(1)",
        "data:text/html,<h1>pwn</h1>",
        "file:///etc/passwd",
        "vbscript:msgbox(1)",
        "blob:https://localhost/abc",
        "about:blank",
        "ws://localhost:8000/ws",
        "wss://localhost:8000/ws",
        "myapp://",
        "myapp://cb\r\nX-Test: 1",
        "myapp://cb\x7f",
    ]
    for uri in blocked_uris:
        res = client.get(
            "/oauth2/authorize",
            params={
                "response_type": "token",
                "client_id": "deeplink-app",
                "redirect_uri": uri,
                "scope": "data:heart_rate:read",
            },
            headers=auth_headers,
            follow_redirects=False,
        )
        assert res.status_code == 400, f"Expected blocked redirect_uri: {uri}"

    # Allowlisted external host via OAUTH_ALLOWED_REDIRECT_HOSTS
    monkeypatch.setenv("OAUTH_ALLOWED_REDIRECT_HOSTS", '["localhost","127.0.0.1","partner.test"]')
    get_settings.cache_clear()
    try:
        res_ok = client.get(
            "/oauth2/authorize",
            params={
                "response_type": "token",
                "client_id": "partner-app",
                "redirect_uri": "https://partner.test/oauth/cb",
                "scope": "data:heart_rate:read",
            },
            headers=auth_headers,
            follow_redirects=False,
        )
        assert res_ok.status_code == 302
    finally:
        monkeypatch.delenv("OAUTH_ALLOWED_REDIRECT_HOSTS", raising=False)
        get_settings.cache_clear()


def test_oauth2_device_flow_full_lifecycle(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    pat = _create_pat(client, auth_headers, "Device Approver", ["telemetry:read", "profile:read"])
    client.cookies.clear()

    # 1. Initiate Device Authorization (also verify X-Forwarded-* origin detection)
    init_res = client.post(
        "/oauth2/device_authorization",
        data={
            "client_id": "vr-telemetry-app",
            "scope": "data:heart_rate:read profile:read",
        },
        headers={
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "telemetry.example.test",
        },
    )
    assert init_res.status_code == 200
    init_data = init_res.json()
    device_code = init_data["device_code"]
    user_code = init_data["user_code"]
    assert re.match(r"^[A-Z0-9]{4}-[A-Z0-9]{4}$", user_code)
    assert init_data["verification_uri"] == "https://telemetry.example.test/oauth2/device"
    assert (
        init_data["verification_uri_complete"]
        == f"https://telemetry.example.test/oauth2/device?user_code={user_code}"
    )
    assert init_data["expires_in"] == 600
    assert init_data["interval"] == 5

    # Also mounted under /api/v1/oauth2/device_authorization (JSON body)
    v1_init = client.post(
        "/api/v1/oauth2/device_authorization",
        json={"client_id": "v1-device", "scope": "data:heart_rate:read"},
    )
    assert v1_init.status_code == 200
    assert "device_code" in v1_init.json()

    # Malicious X-Forwarded-Host with '#' fragment falls back safely to request.base_url
    bad_host_init = client.post(
        "/oauth2/device_authorization",
        json={"client_id": "bad-host-device", "scope": "data:heart_rate:read"},
        headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "evil.test#frag"},
    )
    assert bad_host_init.status_code == 200
    assert "#" not in bad_host_init.json()["verification_uri"]
    assert "evil.test" not in bad_host_init.json()["verification_uri"]

    # 2. Polling while pending returns RFC 8628 authorization_pending
    pending_res = client.post(
        "/oauth2/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": device_code,
            "client_id": "vr-telemetry-app",
        },
    )
    assert pending_res.status_code == 400
    assert pending_res.json() == {
        "error": "authorization_pending",
        "error_description": "authorization pending",
    }

    # 3. GET /oauth2/device pre-fills user_code & shows client preview
    verify_page = client.get(f"/oauth2/device?user_code={user_code}")
    assert verify_page.status_code == 200
    assert user_code in verify_page.text
    assert "vr-telemetry-app" in verify_page.text
    assert 'src="/oauth2/assets/oauth-ui.js"' in verify_page.text
    csrf_dev = _extract_csrf_token(verify_page.text)

    # Wrong CSRF fails with 403
    bad_csrf = client.post(
        "/oauth2/device",
        data={
            "csrf_token": "bad_token",
            "user_code": user_code,
            "action": "approve",
            "token": pat,
        },
    )
    assert bad_csrf.status_code == 403

    # 4. Approve device with PAT + remember_session=1
    approve_res = client.post(
        "/oauth2/device",
        data={
            "csrf_token": csrf_dev,
            "user_code": user_code.replace("-", "").lower(),  # normalization test
            "action": "approve",
            "token": pat,
            "remember_session": "1",
        },
    )
    assert approve_res.status_code == 200
    assert "Device Approved" in approve_res.text
    assert "pawsitive_oauth2_session=" in approve_res.headers.get("set-cookie", "")

    # 5. Wrong client_id fails with invalid_grant without consuming token
    wrong_client = client.post(
        "/oauth2/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": device_code,
            "client_id": "other-client",
        },
    )
    assert wrong_client.status_code == 400
    assert wrong_client.json()["error"] == "invalid_grant"

    # 6. Poll with correct device_code + client_id -> HTTP 200 + scoped PAT
    tok_res = client.post(
        "/oauth2/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": device_code,
            "client_id": "vr-telemetry-app",
        },
    )
    assert tok_res.status_code == 200
    tok_body = tok_res.json()
    assert tok_body["access_token"].startswith("paw_pat_")
    assert tok_body["token_type"] == "bearer"
    assert tok_body["expires_in"] == 31536000
    assert "data:heart_rate:read" in tok_body["scope"]

    # Issued token works on telemetry profile endpoint
    prof = client.get(
        "/api/v1/profile",
        headers={"Authorization": f"Bearer {tok_body['access_token']}"},
    )
    assert prof.status_code == 200

    # 7. Single-use replay check -> invalid_grant (access token already issued)
    replay = client.post(
        "/oauth2/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": device_code,
            "client_id": "vr-telemetry-app",
        },
    )
    assert replay.status_code == 400
    assert replay.json() == {
        "error": "invalid_grant",
        "error_description": "access token already issued",
    }

    # 8. Deny flow (using persisted pawsitive_oauth2_session cookie — 1-click, no token field)
    deny_init = client.post(
        "/oauth2/device_authorization",
        json={"client_id": "unwanted-app", "scope": "data:heart_rate:read"},
    ).json()
    deny_page = client.get(f"/oauth2/device?user_code={deny_init['user_code']}")
    assert "Signed in via active browser session" in deny_page.text
    csrf_deny = _extract_csrf_token(deny_page.text)
    deny_post = client.post(
        "/oauth2/device",
        data={
            "csrf_token": csrf_deny,
            "user_code": deny_init["user_code"],
            "action": "deny",
        },
    )
    assert deny_post.status_code == 200
    assert "Authorization Denied" in deny_post.text

    deny_poll = client.post(
        "/oauth2/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": deny_init["device_code"],
            "client_id": "unwanted-app",
        },
    )
    assert deny_poll.status_code == 400
    assert deny_poll.json() == {
        "error": "invalid_grant",
        "error_description": "user didn't grant access",
    }

    # 9. Expired device code flow
    exp_init = client.post(
        "/oauth2/device_authorization",
        json={"client_id": "late-app", "scope": "data:heart_rate:read"},
    ).json()

    async def _expire_device_code() -> None:
        factory = get_session_factory()
        async with factory() as db:
            await db.execute(
                update(OAuthDeviceCode)
                .where(OAuthDeviceCode.user_code == exp_init["user_code"])
                .values(expires_at=now_ms() - 5000)
            )
            await db.commit()

    asyncio.run(_expire_device_code())

    exp_poll = client.post(
        "/oauth2/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": exp_init["device_code"],
            "client_id": "late-app",
        },
    )
    assert exp_poll.status_code == 400
    assert exp_poll.json() == {
        "error": "expired_token",
        "error_description": "device code expired",
    }


def test_websocket_pre_accept_http_401_and_400_denials(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    valid_pat = _create_pat(client, auth_headers, "Valid WS PAT", ["telemetry:read"])
    diary_only_pat = _create_pat(client, auth_headers, "Diary Only PAT", ["diary:read"])
    expired_pat = _create_pat(client, auth_headers, "Expired WS PAT", ["telemetry:read"])
    client.cookies.clear()

    async def _expire_pat() -> None:
        factory = get_session_factory()
        async with factory() as db:
            await db.execute(
                update(ApiToken)
                .where(ApiToken.token_hash == hash_api_token(expired_pat))
                .values(expires_at=now_ms() - 5000)
            )
            await db.commit()

    asyncio.run(_expire_pat())

    # WS v1: missing token -> HTTP 401 (never 403!)
    with (
        pytest.raises(WebSocketDenialResponse) as exc_v1_missing,
        client.websocket_connect("/api/v1/data/real_time"),
    ):
        pass
    assert exc_v1_missing.value.status_code == 401
    assert exc_v1_missing.value.json() == {
        "error_code": "7005",
        "error_message": "token_not_found",
    }

    # WS v1: invalid token -> HTTP 401 7005
    with (
        pytest.raises(WebSocketDenialResponse) as exc_v1_bad,
        client.websocket_connect("/api/v1/data/real_time?access_token=paw_pat_does_not_exist"),
    ):
        pass
    assert exc_v1_bad.value.status_code == 401
    assert exc_v1_bad.value.json() == {
        "error_code": "7005",
        "error_message": "token_not_found",
    }

    # WS v1: expired PAT -> HTTP 401 7006
    with (
        pytest.raises(WebSocketDenialResponse) as exc_v1_exp,
        client.websocket_connect(f"/api/v1/data/real_time?access_token={expired_pat}"),
    ):
        pass
    assert exc_v1_exp.value.status_code == 401
    assert exc_v1_exp.value.json() == {
        "error_code": "7006",
        "error_message": "token_expired",
    }

    # WS v1: missing required scope -> HTTP 400 6003
    with (
        pytest.raises(WebSocketDenialResponse) as exc_v1_scope,
        client.websocket_connect(f"/api/v1/data/real_time?access_token={diary_only_pat}"),
    ):
        pass
    assert exc_v1_scope.value.status_code == 400
    assert exc_v1_scope.value.json() == {
        "error_code": "6003",
        "error_message": "error_invalid_scope",
    }

    # WS v1: ?types= param -> HTTP 400 6009
    with (
        pytest.raises(WebSocketDenialResponse) as exc_v1_types,
        client.websocket_connect(
            f"/api/v1/data/real_time?access_token={valid_pat}&types=heart_rate"
        ),
    ):
        pass
    assert exc_v1_types.value.status_code == 400
    assert exc_v1_types.value.json() == {
        "error_code": "6009",
        "error_message": "error_types_param_requires_v2_real_time",
    }

    # WS v2: missing token -> HTTP 401 7005
    with (
        pytest.raises(WebSocketDenialResponse) as exc_v2_missing,
        client.websocket_connect("/api/v2/data/real_time?types=heart_rate"),
    ):
        pass
    assert exc_v2_missing.value.status_code == 401
    assert exc_v2_missing.value.json() == {
        "error_code": "7005",
        "error_message": "token_not_found",
    }

    # WS v2: expired JWT -> HTTP 401 7006
    expired_jwt = create_access_token(subject="user-1", expires_delta_minutes=-5)
    with (
        pytest.raises(WebSocketDenialResponse) as exc_v2_exp,
        client.websocket_connect(
            f"/api/v2/data/real_time?access_token={expired_jwt}&types=heart_rate"
        ),
    ):
        pass
    assert exc_v2_exp.value.status_code == 401
    assert exc_v2_exp.value.json() == {
        "error_code": "7006",
        "error_message": "token_expired",
    }

    # WS v2: missing required scope -> HTTP 400 6003
    with (
        pytest.raises(WebSocketDenialResponse) as exc_v2_scope,
        client.websocket_connect(
            f"/api/v2/data/real_time?access_token={diary_only_pat}&types=heart_rate"
        ),
    ):
        pass
    assert exc_v2_scope.value.status_code == 400
    assert exc_v2_scope.value.json() == {
        "error_code": "6003",
        "error_message": "error_invalid_scope",
    }


def test_rest_telemetry_error_envelopes(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    diary_only_pat = _create_pat(client, auth_headers, "Diary PAT", ["diary:read"])
    expired_pat = _create_pat(client, auth_headers, "Expired REST PAT", ["telemetry:read"])
    client.cookies.clear()

    async def _expire_pat() -> None:
        factory = get_session_factory()
        async with factory() as db:
            await db.execute(
                update(ApiToken)
                .where(ApiToken.token_hash == hash_api_token(expired_pat))
                .values(expires_at=now_ms() - 5000)
            )
            await db.commit()

    asyncio.run(_expire_pat())

    # Missing auth -> 401 + 7009
    for path in (
        "/api/v1/data/heart_rate/latest",
        "/api/v1/statistics",
        "/api/v1/token/validate",
        "/api/v1/profile",
        "/api/v1/widgets",
    ):
        res = client.get(path)
        assert res.status_code == 401
        body = res.json()
        assert body["error_code"] == "7009"
        assert body["error_message"] == "missing_authorization_header"
        assert isinstance(body["detail"], str)

    # Invalid token -> 401 + 7005
    res_bad = client.get("/api/v1/token/validate?access_token=paw_pat_not_real")
    assert res_bad.status_code == 401
    assert res_bad.json()["error_code"] == "7005"
    assert res_bad.json()["error_message"] == "token_not_found"

    # Expired token -> 401 + 7006
    res_exp = client.get(f"/api/v1/token/validate?access_token={expired_pat}")
    assert res_exp.status_code == 401
    assert res_exp.json()["error_code"] == "7006"
    assert res_exp.json()["error_message"] == "token_expired"

    # Invalid scope -> 403 + 7011
    res_scope = client.get(
        "/api/v1/data/heart_rate/latest",
        headers={"Authorization": f"Bearer {diary_only_pat}"},
    )
    assert res_scope.status_code == 403
    assert res_scope.json()["error_code"] == "7011"
    assert res_scope.json()["error_message"] == "error_invalid_scope"

    res_write_scope = client.post(
        "/api/v1/data",
        headers={"Authorization": f"Bearer {diary_only_pat}"},
        json={"measured_at": now_ms(), "data": {"heart_rate": 75}},
    )
    assert res_write_scope.status_code == 403
    assert res_write_scope.json()["error_code"] == "7011"
    assert res_write_scope.json()["error_message"] == "error_invalid_scope"

    # Unsupported time_range -> 400 + 7015
    res_tr = client.get("/api/v1/statistics?time_range=99d", headers=auth_headers)
    assert res_tr.status_code == 400
    assert res_tr.json()["error_code"] == "7015"
    assert res_tr.json()["error_message"] == "no_supported_time_range_24h_7d_30d"

    # Empty write payload -> 400 + 6007
    res_empty = client.post(
        "/api/v1/data",
        headers=auth_headers,
        json={"measured_at": now_ms(), "data": {}},
    )
    assert res_empty.status_code == 400
    assert res_empty.json()["error_code"] == "6007"
    assert res_empty.json()["error_message"] == "error_invalid_write_request"

    # Invalid response_mode -> 422 + 6004
    res_mode = client.get(
        "/api/v1/data/heart_rate/latest?response_mode=unsupported",
        headers=auth_headers,
    )
    assert res_mode.status_code == 422
    assert res_mode.json()["error_code"] == "6004"
    assert res_mode.json()["error_message"] == "error_invalid_response_mode"


def test_ui_and_widget_compatibility_routes(client: TestClient) -> None:
    # 1. /ui/integrations renders branded confirmation HTML page
    res_int = client.get("/ui/integrations")
    assert res_int.status_code == 200
    assert "Integration Connected" in res_int.text
    assert "Open Live Heart Rate" in res_int.text
    assert "Manage Tokens" in res_int.text

    # 2. /ui/{rest:path} redirects cleanly to /
    for path in ("/ui/dashboard", "/ui/settings/tokens"):
        res_ui = client.get(path, follow_redirects=False)
        assert res_ui.status_code == 302
        assert res_ui.headers["location"] == "/"

    # 3. /widget/{id} redirects cleanly to Pawsitive's native OBS overlay /widget/view/{id}
    res_w_qs = client.get("/widget/wid-123?token=share_abc&theme=dark", follow_redirects=False)
    assert res_w_qs.status_code == 302
    assert res_w_qs.headers["location"] == "/widget/view/wid-123?token=share_abc&theme=dark"

    res_w = client.get("/widget/wid-123", follow_redirects=False)
    assert res_w.status_code == 302
    assert res_w.headers["location"] == "/widget/view/wid-123"

    # 4. /widget/view/{id} does NOT redirect (prevents loop; served by SPA in production)
    res_view = client.get("/widget/view/wid-123?token=share_abc", follow_redirects=False)
    assert res_view.status_code != 302
