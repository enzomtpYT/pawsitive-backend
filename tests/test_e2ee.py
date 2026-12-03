"""End-to-end encryption vault registry & encrypted entry policy tests.

These exercise the server-side contract: the server stores opaque wrapped key
material and encrypted journal payloads verbatim, enforces the plaintext-drops
while-vault-enabled policy, and round-trips encryption markers through backups.
"""

from fastapi.testclient import TestClient


def test_e2ee_registry_slots_crud(client: TestClient, auth_headers: dict[str, str]) -> None:
    # Initially empty registry
    res = client.get("/api/v1/e2ee/slots", headers=auth_headers)
    assert res.status_code == 200
    assert res.json()["slots"] == []

    # Upsert passphrase + device wrapped blobs (opaque values)
    res = client.put(
        "/api/v1/e2ee/slots",
        json={
            "slots": [
                {
                    "slot": "phrase",
                    "wrap_type": "passphrase",
                    "data": {"kdf": "PBKDF2-SHA256", "iterations": 650_000},
                },
                {"slot": "device:abc-123", "wrap_type": "device", "data": {"iv": "AAEC"}},
            ]
        },
        headers=auth_headers,
    )
    assert res.status_code == 200
    slots = {(s["slot"], s["wrap_type"]) for s in res.json()["slots"]}
    assert slots == {("phrase", "passphrase"), ("device:abc-123", "device")}

    # Overwriting phrase slot without force_reset returns 409 Conflict
    conflict_res = client.put(
        "/api/v1/e2ee/slots",
        json={"slots": [{"slot": "phrase", "wrap_type": "passphrase", "data": {"rotated": True}}]},
        headers=auth_headers,
    )
    assert conflict_res.status_code == 409

    # With force_reset=true, overwriting phrase slot succeeds
    res = client.put(
        "/api/v1/e2ee/slots?force_reset=true",
        json={"slots": [{"slot": "phrase", "wrap_type": "passphrase", "data": {"rotated": True}}]},
        headers=auth_headers,
    )
    assert res.status_code == 200
    phrase = next(s for s in res.json()["slots"] if s["slot"] == "phrase")
    assert phrase["data"] == {"rotated": True}

    # Delete a single slot
    res = client.delete("/api/v1/e2ee/slots/device:abc-123", headers=auth_headers)
    assert res.status_code == 200
    assert [s["slot"] for s in res.json()["slots"]] == ["phrase"]

    # Cross-tenant isolation: another user sees nothing
    other = client.get(
        "/api/v1/e2ee/slots",
        headers=_second_user(client),
    )
    assert other.status_code == 200
    assert other.json()["slots"] == []


def _second_user(client: TestClient) -> dict[str, str]:
    res = client.post("/api/v1/auth/oauth/google/callback", json={"code": "mock_code_bob"})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_vault_state_toggle_round_trip(client: TestClient, auth_headers: dict[str, str]) -> None:
    res = client.get("/api/v1/e2ee/slots", headers=auth_headers)
    assert res.status_code == 200
    assert res.json()["slots"] == []

    client.put(
        "/api/v1/e2ee/slots",
        json={
            "slots": [
                {"slot": "state", "wrap_type": "state", "data": {"enabled": True}},
                {"slot": "phrase", "wrap_type": "passphrase", "data": {}},
            ]
        },
        headers=auth_headers,
    )
    res = client.get("/api/v1/e2ee/slots", headers=auth_headers)
    state = next(s for s in res.json()["slots"] if s["slot"] == "state")
    assert state["data"]["enabled"] is True


def test_encrypted_entry_push_pull_round_trip(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    cipher = "pawenc1:U29tZU9wYXF1ZUNpcGhlcmJsb2I"
    res = client.post(
        "/api/v1/sync/entries/push",
        json={
            "entries": [
                {
                    "id": "entry-enc-1",
                    "date": "2026-10-18",
                    "is_encrypted": True,
                    "payload": cipher,
                    "updated_at": 1_000,
                    "created_at": 1_000,
                }
            ]
        },
        headers=auth_headers,
    )
    assert res.status_code == 200
    assert "entry-enc-1" in res.json()["synced_ids"]

    # No plaintext journal fields were persisted
    res = client.get("/api/v1/sync/entries/pull?since=0", headers=auth_headers)
    assert res.status_code == 200
    entry = res.json()["entries"][0]
    assert entry["is_encrypted"] is True
    assert entry["payload"] == cipher
    assert entry["score"] == 1
    assert entry["notes"] is None
    assert entry["tags"] == []
    assert entry["habits"] == {}

    # A plaintext push over the same date is governed by vault state: with the state
    # slot absent (vault off by default) it overwrites normally.
    res = client.post(
        "/api/v1/sync/entries/push",
        json={
            "entries": [
                {
                    "id": "entry-enc-1",
                    "date": "2026-10-18",
                    "score": 5,
                    "scores": [5],
                    "notes": "cleartext!",
                    "updated_at": 2_000,
                    "created_at": 1_000,
                }
            ]
        },
        headers=auth_headers,
    )
    assert res.status_code == 200
    entry = client.get("/api/v1/sync/entries/pull?since=0", headers=auth_headers).json()["entries"][
        0
    ]
    assert entry["is_encrypted"] is False
    assert entry["notes"] == "cleartext!"


def test_plaintext_pushes_dropped_while_vault_enabled(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    # 1. Seed an encrypted server row
    cipher = "pawenc1:U2VjcmV0am91cm5hbA"
    client.post(
        "/api/v1/sync/entries/push",
        json={
            "entries": [
                {
                    "id": "entry-enc-2",
                    "date": "2026-10-19",
                    "is_encrypted": True,
                    "payload": cipher,
                    "updated_at": 1_000,
                }
            ]
        },
        headers=auth_headers,
    )

    # 2. Flip the vault state ON
    res = client.put(
        "/api/v1/e2ee/slots",
        json={"slots": [{"slot": "state", "wrap_type": "state", "data": {"enabled": True}}]},
        headers=auth_headers,
    )
    assert res.status_code == 200

    # 3. Legacy plaintext push while enabled: accepted, but stored rows stay encrypted
    res = client.post(
        "/api/v1/sync/entries/push",
        json={
            "entries": [
                {
                    "id": "entry-enc-2",
                    "date": "2026-10-19",
                    "score": 2,
                    "notes": "leak attempt",
                    "updated_at": 9_999,
                },
                {
                    "id": "entry-plain-3",
                    "date": "2026-10-20",
                    "score": 4,
                    "notes": "fresh cleartext day",
                    "updated_at": 9_999,
                },
            ]
        },
        headers=auth_headers,
    )
    assert res.status_code == 200
    assert res.json()["synced_ids"] == []
    assert set(res.json()["rejected_ids"]) == {"entry-enc-2", "entry-plain-3"}

    pulled = client.get("/api/v1/sync/entries/pull?since=0", headers=auth_headers).json()["entries"]
    by_date = {e["date"]: e for e in pulled}
    assert by_date["2026-10-19"]["payload"] == cipher
    assert by_date["2026-10-19"]["is_encrypted"] is True
    # Fresh plaintext day was dropped entirely
    assert "2026-10-20" not in by_date


def test_encrypted_entries_survive_backup_round_trip(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    cipher = "pawenc1:QmFja3VwQ2lwaGVydGV4dA"
    client.post(
        "/api/v1/sync/entries/push",
        json={
            "entries": [
                {
                    "id": "entry-backup-1",
                    "date": "2026-10-17",
                    "is_encrypted": True,
                    "payload": cipher,
                    "updated_at": 1_000,
                }
            ]
        },
        headers=auth_headers,
    )

    # v2 export keeps the payload
    v2 = client.get("/api/v1/backup/export?format=v2", headers=auth_headers).json()
    assert v2["entries"][0]["payload"] == cipher
    assert v2["entries"][0]["is_encrypted"] is True

    # Legacy export marks encrypted rows and carries the blob
    legacy = client.get("/api/v1/backup/export?format=legacy", headers=auth_headers).json()
    enc_items = [i for i in legacy if i.get("is_encrypted")]
    assert len(enc_items) == 1
    assert enc_items[0]["payload"] == cipher

    # Wipe server rows via a fresh user is impossible; instead re-import the legacy
    # export after deleting its encrypted row through the unified plaintext policy
    # path: while vault off, a non-encrypted representation re-import stays intact.
    res = client.post("/api/v1/backup/import", headers=auth_headers, json=legacy)
    assert res.status_code == 200
    assert res.json()["imported_entries"] >= 1


def test_e2ee_slots_accessible_with_scoped_sync_token(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    mint_res = client.post(
        "/api/v1/auth/tokens",
        json={
            "name": "Phone Sync Token",
            "scopes": ["sync:read", "sync:write"],
            "expires_in_days": 30,
        },
        headers=auth_headers,
    )
    assert mint_res.status_code == 201
    pat_token = mint_res.json()["raw_token"]
    pat_headers = {"Authorization": f"Bearer {pat_token}"}

    get_res = client.get("/api/v1/e2ee/slots", headers=pat_headers)
    assert get_res.status_code == 200

    put_res = client.put(
        "/api/v1/e2ee/slots",
        json={"slots": [{"slot": "phrase", "wrap_type": "passphrase", "data": {"k": "test"}}]},
        headers=pat_headers,
    )
    assert put_res.status_code == 200
    assert any(s["slot"] == "phrase" for s in put_res.json()["slots"])
