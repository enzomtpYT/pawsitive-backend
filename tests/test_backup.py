import json

from fastapi.testclient import TestClient


def test_import_legacy_pawsitive_backup_and_export_both_formats(
    client: TestClient,
    auth_headers: dict[str, str],
    second_user_headers: dict[str, str],
) -> None:
    """Test importing Pawsitive's mobile JSON array backup and restoring v2 snapshot."""
    legacy_backup = [
        {
            "date": "2026-3-5",
            "type": "MOOD",
            "scores": [2, 4, 5],
            "notes": "Started out tired, ended great!",
            "tags": [
                {"type": "Emotions", "entries": ["Grateful", "Calm"]},
                {"type": "Activities", "entries": ["Reading", "Walk"]},
                {"type": "Social", "entries": ["Friends"]},
            ],
            "habits": {
                "Water": 8,
                "Reading time": 45,
                "123e4567-e89b-12d3-a456-426614174000": 99,  # Raw UUID must be ignored
            },
            "images": ["local_img_1.jpg"],
        }
    ]

    # 1. Import legacy array via JSON body
    imp_res = client.post("/api/v1/backup/import", headers=auth_headers, json=legacy_backup)
    assert imp_res.status_code == 200
    summary = imp_res.json()
    assert summary["detected_format"] == "pawsitive_legacy_array"
    assert summary["imported_entries"] == 1
    # 3 tag categories (Emotions, Activities, Social) + 2 habit categories (Water, Reading time) = 5
    assert summary["imported_categories"] == 5
    assert summary["imported_custom_tags"] == 5

    # 2. Export as legacy Pawsitive format and verify date formatting + UUID filtering
    legacy_exp = client.get("/api/v1/backup/export?format=legacy", headers=auth_headers)
    assert legacy_exp.status_code == 200
    legacy_arr = legacy_exp.json()
    assert len(legacy_arr) == 1
    assert legacy_arr[0]["date"] == "2026-3-5"
    assert legacy_arr[0]["scores"] == [2, 4, 5]
    assert "Water" in legacy_arr[0]["habits"]
    assert "123e4567-e89b-12d3-a456-426614174000" not in legacy_arr[0]["habits"]

    # 3. Customize user settings and custom palette, then export full v2 snapshot
    client.put(
        "/api/v1/settings",
        headers=auth_headers,
        json={
            "theme_mode": "dark",
            "is_amoled": True,
            "active_palette_id": "pal_ocean_custom",
            "biometric_lock_enabled": False,
            "updated_at": 9999999999999,
        },
    )
    client.post(
        "/api/v1/settings/palettes",
        headers=auth_headers,
        json=[
            {
                "id": "pal_ocean_custom",
                "name": "Deep Sea",
                "colors": [1, 2, 3, 4, 5],
                "is_custom": True,
                "updated_at": 9999999999999,
            }
        ],
    )

    v2_exp = client.get("/api/v1/backup/export?format=v2", headers=auth_headers)
    assert v2_exp.status_code == 200
    v2_snapshot = v2_exp.json()
    assert v2_snapshot["version"] == 2
    assert v2_snapshot["settings"]["active_palette_id"] == "pal_ocean_custom"
    assert len(v2_snapshot["custom_palettes"]) == 1
    assert len(v2_snapshot["entries"]) == 1
    assert v2_snapshot["entries"][0]["date"] == "2026-03-05"

    # 4. Upload the v2 snapshot file into the second user's account via /backup/import/file
    file_bytes = json.dumps(v2_snapshot).encode("utf-8")
    upload_res = client.post(
        "/api/v1/backup/import/file",
        headers=second_user_headers,
        files={"file": ("PAWSITIVE-BACKUP-V2.json", file_bytes, "application/json")},
    )
    assert upload_res.status_code == 200
    up_summary = upload_res.json()
    assert up_summary["detected_format"] == "v2_envelope"
    assert up_summary["imported_entries"] == 1
    assert up_summary["imported_custom_palettes"] == 1
    assert up_summary["settings_updated"] is True

    # Verify second user now has the restored settings and entries
    bob_settings = client.get("/api/v1/settings", headers=second_user_headers).json()
    assert bob_settings["active_palette_id"] == "pal_ocean_custom"
    assert bob_settings["is_amoled"] is True
