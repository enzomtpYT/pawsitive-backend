import io
from typing import Any

from fastapi.testclient import TestClient
from src.services.storage_service import S3StorageBackend, override_storage_backend


class _MockS3Client:
    """In-memory mock S3 client to test S3StorageBackend without external network calls."""

    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}

    def put_object(self, Bucket: str, Key: str, Body: bytes, ContentType: str) -> None:
        _ = ContentType
        self.objects[(Bucket, Key)] = Body

    def get_object(self, Bucket: str, Key: str) -> dict[str, Any]:
        if (Bucket, Key) not in self.objects:
            raise FileNotFoundError(Key)
        return {"Body": io.BytesIO(self.objects[(Bucket, Key)])}

    def delete_object(self, Bucket: str, Key: str) -> None:
        self.objects.pop((Bucket, Key), None)


def test_photo_upload_deduplication_download_and_delete(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    fake_jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01test_image_bytes\xff\xd9"

    # 1. First upload
    res1 = client.post(
        "/api/v1/media/photos",
        headers=auth_headers,
        data={"entry_id": "entry-photo-1"},
        files={"file": ("sunset.jpg", fake_jpeg, "image/jpeg")},
    )
    assert res1.status_code == 201
    photo1 = res1.json()
    photo_id = photo1["id"]
    assert photo1["size_bytes"] == len(fake_jpeg)
    assert photo1["entry_id"] == "entry-photo-1"

    # 2. Second upload of identical bytes -> SHA-256 deduplication returns same photo ID
    res2 = client.post(
        "/api/v1/media/photos",
        headers=auth_headers,
        files={"file": ("duplicate_name.jpg", fake_jpeg, "image/jpeg")},
    )
    assert res2.status_code == 201
    assert res2.json()["id"] == photo_id

    # 3. List photos
    list_res = client.get(
        "/api/v1/media/photos?entry_id=entry-photo-1",
        headers=auth_headers,
    )
    assert list_res.status_code == 200
    assert len(list_res.json()) == 1

    # 4. Download photo binary
    dl_res = client.get(f"/api/v1/media/photos/{photo_id}", headers=auth_headers)
    assert dl_res.status_code == 200
    assert dl_res.content == fake_jpeg
    assert dl_res.headers["content-type"] == "image/jpeg"

    # 5. Reject unsupported MIME type
    bad_res = client.post(
        "/api/v1/media/photos",
        headers=auth_headers,
        files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
    )
    assert bad_res.status_code == 415

    # 6. Delete photo
    del_res = client.delete(f"/api/v1/media/photos/{photo_id}", headers=auth_headers)
    assert del_res.status_code == 204

    # Verify 404 after deletion
    dl_after = client.get(f"/api/v1/media/photos/{photo_id}", headers=auth_headers)
    assert dl_after.status_code == 404


def test_s3_storage_backend_driver(client: TestClient, auth_headers: dict[str, str]) -> None:
    mock_s3 = _MockS3Client()
    s3_backend = S3StorageBackend(
        endpoint_url="http://localhost:9000",
        access_key="minio",
        secret_key="minio123",
        bucket_name="pawsitive-test-bucket",
        region="us-east-1",
        s3_client=mock_s3,
    )
    override_storage_backend(s3_backend)

    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR_mock_png_content"
    up_res = client.post(
        "/api/v1/media/photos",
        headers=auth_headers,
        files={"file": ("memory.png", png_bytes, "image/png")},
    )
    assert up_res.status_code == 201
    photo = up_res.json()
    assert photo["storage_backend"] == "s3"

    dl_res = client.get(f"/api/v1/media/photos/{photo['id']}", headers=auth_headers)
    assert dl_res.status_code == 200
    assert dl_res.content == png_bytes

    del_res = client.delete(f"/api/v1/media/photos/{photo['id']}", headers=auth_headers)
    assert del_res.status_code == 204
    assert len(mock_s3.objects) == 0
