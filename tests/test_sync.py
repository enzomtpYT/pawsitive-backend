import json

from fastapi.testclient import TestClient


def test_mobile_entry_push_pull_and_sqlite_string_coercion(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    """Verify Pawsitive mobile's exact DayEntry.toMap() format (JSON-encoded strings & 0/1 ints)."""
    mobile_sqlite_entry = {
        "id": "e622415d-5976-46c5-926e-4404ff73f081",
        "date": "2026-10-14",
        "score": 5,
        "scores": json.dumps([3, 4, 5]),
        "palette_id": "sunset",
        "notes": "Productive session with SQLite stringified fields!",
        "tags": json.dumps(["Work", "Coding"]),
        "emotions": json.dumps(["Happy", "Focused"]),
        "habits": json.dumps({"Water": 6.0, "Meditation": 20.0}),
        "images": json.dumps(["photo_1", "photo_2"]),
        "created_at": 1728920000000,
        "updated_at": 1728920000000,
        "is_synced": 0,
        "is_deleted": 0,
    }

    push_res = client.post(
        "/api/v1/sync/entries/push",
        headers=auth_headers,
        json={"entries": [mobile_sqlite_entry]},
    )
    assert push_res.status_code == 200
    assert mobile_sqlite_entry["id"] in push_res.json()["synced_ids"]

    pull_res = client.get("/api/v1/sync/entries/pull?since=0", headers=auth_headers)
    assert pull_res.status_code == 200
    pulled = pull_res.json()["entries"]
    assert len(pulled) == 1
    entry = pulled[0]
    assert entry["id"] == mobile_sqlite_entry["id"]
    assert entry["scores"] == [3, 4, 5]
    assert entry["tags"] == ["Work", "Coding"]
    assert entry["emotions"] == ["Happy", "Focused"]
    assert entry["habits"] == {"Water": 6.0, "Meditation": 20.0}
    assert entry["images"] == ["photo_1", "photo_2"]
    assert entry["is_deleted"] is False


def test_lww_conflict_resolution_for_entries(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    entry_id = "entry-lww-1"
    base_entry = {
        "id": entry_id,
        "date": "2026-10-15",
        "score": 4,
        "notes": "Version at t=1000",
        "created_at": 1000,
        "updated_at": 1000,
        "is_deleted": False,
    }
    client.post(
        "/api/v1/sync/entries/push",
        headers=auth_headers,
        json={"entries": [base_entry]},
    )

    # Push stale update (t=500 < 1000) -> server must retain t=1000
    stale_entry = {**base_entry, "score": 1, "notes": "Stale t=500", "updated_at": 500}
    client.post(
        "/api/v1/sync/entries/push",
        headers=auth_headers,
        json={"entries": [stale_entry]},
    )

    pull_1 = client.get("/api/v1/sync/entries/pull?since=0", headers=auth_headers).json()
    assert pull_1["entries"][0]["score"] == 4
    assert pull_1["entries"][0]["notes"] == "Version at t=1000"

    # Push newer update (t=2000 > 1000) -> server must update to t=2000
    newer_entry = {**base_entry, "score": 5, "notes": "Newer t=2000", "updated_at": 2000}
    client.post(
        "/api/v1/sync/entries/push",
        headers=auth_headers,
        json={"entries": [newer_entry]},
    )

    pull_2 = client.get("/api/v1/sync/entries/pull?since=1500", headers=auth_headers).json()
    assert len(pull_2["entries"]) == 1
    assert pull_2["entries"][0]["score"] == 5
    assert pull_2["entries"][0]["notes"] == "Newer t=2000"


def test_unified_sync_all_user_entities_and_settings_endpoints(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    payload = {
        "entries": [
            {
                "id": "e-1",
                "date": "2026-10-16",
                "score": 5,
                "scores": [4, 5],
                "palette_id": "custom_pal_1",
                "tags": ["Gym"],
                "emotions": ["Proud"],
                "habits": {"Pushups": 50.0},
                "created_at": 5000,
                "updated_at": 5000,
            }
        ],
        "categories": [
            {
                "id": "cat_fitness",
                "name": "Fitness",
                "type": "counter",
                "unit": "reps",
                "sort_order": 1,
                "updated_at": 5000,
            }
        ],
        "custom_tags": [
            {
                "id": "tag_gym",
                "category_id": "cat_activities",
                "name": "Gym",
                "created_at": 5000,
                "updated_at": 5000,
            }
        ],
        "custom_palettes": [
            {
                "id": "custom_pal_1",
                "name": "My Synthwave Palette",
                "colors": [0xFF111111, 0xFF222222, 0xFF333333, 0xFF444444, 0xFF555555],
                "isCustom": True,
                "updated_at": 5000,
            }
        ],
        "reminders": [
            {
                "id": "rem_1",
                "hour": 20,
                "minute": 30,
                "message": "Time to log your day!",
                "isEnabled": True,
                "updated_at": 5000,
            }
        ],
        "settings": {
            "theme_mode": "dark",
            "is_amoled": True,
            "active_palette_id": "custom_pal_1",
            "biometric_lock_enabled": True,
            "extra_prefs": {"first_day_of_week": "monday"},
            "updated_at": 5000,
        },
    }

    push_res = client.post("/api/v1/sync/push", headers=auth_headers, json=payload)
    assert push_res.status_code == 200
    res_data = push_res.json()
    assert res_data["settings_synced"] is True
    assert res_data["synced_palette_ids"] == ["custom_pal_1"]
    assert res_data["synced_category_ids"] == ["cat_fitness"]
    assert res_data["synced_tag_ids"] == ["tag_gym"]
    assert res_data["synced_reminder_ids"] == ["rem_1"]

    # Verify via /api/v1/sync/pull
    pull_res = client.get("/api/v1/sync/pull?since=0", headers=auth_headers)
    assert pull_res.status_code == 200
    pulled = pull_res.json()
    assert pulled["settings"]["theme_mode"] == "dark"
    assert pulled["settings"]["is_amoled"] is True
    assert pulled["settings"]["active_palette_id"] == "custom_pal_1"
    assert len(pulled["custom_palettes"]) == 1
    assert pulled["custom_palettes"][0]["colors"][0] == 0xFF111111
    assert len(pulled["categories"]) == 1
    assert len(pulled["custom_tags"]) == 1
    assert len(pulled["reminders"]) == 1

    # Verify via dedicated REST endpoints under /api/v1/settings/*
    assert client.get("/api/v1/settings", headers=auth_headers).json()["is_amoled"] is True
    assert len(client.get("/api/v1/settings/palettes", headers=auth_headers).json()) == 1
    assert len(client.get("/api/v1/settings/categories", headers=auth_headers).json()) == 1
    assert len(client.get("/api/v1/settings/tags", headers=auth_headers).json()) == 1
    assert len(client.get("/api/v1/settings/reminders", headers=auth_headers).json()) == 1


def test_sync_status_endpoint(client: TestClient, auth_headers: dict[str, str]) -> None:
    # Status before entries
    status_res = client.get("/api/v1/sync/status?since=0", headers=auth_headers)
    assert status_res.status_code == 200
    initial_status = status_res.json()
    assert "has_changes" in initial_status
    assert "latest_server_timestamp" in initial_status
    assert "total_server_entries" in initial_status

    # Push an entry
    mobile_entry = {
        "id": "status-check-entry-1",
        "date": "2026-10-16",
        "score": 4,
        "created_at": 1000,
        "updated_at": 1000,
        "is_deleted": False,
    }
    push_res = client.post(
        "/api/v1/sync/entries/push",
        headers=auth_headers,
        json={"entries": [mobile_entry]},
    )
    assert push_res.status_code == 200

    # Status check with since=0 must have changes
    has_changes_res = client.get("/api/v1/sync/status?since=0", headers=auth_headers)
    assert has_changes_res.status_code == 200
    st = has_changes_res.json()
    assert st["has_changes"] is True
    assert st["latest_server_timestamp"] > 0
    assert st["total_server_entries"] >= 1

    # Status check with since=future timestamp must not have changes
    future_ts = st["latest_server_timestamp"] + 100000
    no_changes_res = client.get(f"/api/v1/sync/status?since={future_ts}", headers=auth_headers)
    assert no_changes_res.status_code == 200
    assert no_changes_res.json()["has_changes"] is False


def test_duplicate_tag_deletion_does_not_delete_canonical_tag(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    # 1. User creates canonical tag "Work" with id "tag-canonical-work"
    push_1 = client.post(
        "/api/v1/sync/push",
        headers=auth_headers,
        json={
            "custom_tags": [
                {
                    "id": "tag-canonical-work",
                    "category_id": "cat_activities",
                    "name": "Work",
                    "created_at": 1000,
                    "updated_at": 1000,
                    "is_deleted": False,
                }
            ]
        },
    )
    assert push_1.status_code == 200

    # 2. Client had a local duplicate "tag-duplicate-work" with same name but different ID,
    # and tries to delete that duplicate.
    push_del_dup = client.post(
        "/api/v1/sync/push",
        headers=auth_headers,
        json={
            "custom_tags": [
                {
                    "id": "tag-duplicate-work",
                    "category_id": "cat_activities",
                    "name": "Work",
                    "created_at": 2000,
                    "updated_at": 2000,
                    "is_deleted": True,
                }
            ]
        },
    )
    assert push_del_dup.status_code == 200

    # 3. Pull all tags from server: canonical tag MUST still exist and NOT be deleted!
    pull_res = client.get("/api/v1/sync/pull?since=0", headers=auth_headers)
    assert pull_res.status_code == 200
    tags = pull_res.json()["custom_tags"]
    work_tags = [t for t in tags if t["name"].strip().lower() == "work" and not t["is_deleted"]]
    assert len(work_tags) == 1
    assert work_tags[0]["id"] == "tag-canonical-work"
