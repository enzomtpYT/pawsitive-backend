import asyncio
import hashlib
from pathlib import Path
from typing import Any, Protocol

import boto3
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.config import get_settings
from src.core.security import now_ms
from src.models.entry import EntryPhotoModel
from src.schemas.entry import EntryPhotoSchema

ALLOWED_IMAGE_MIMES: dict[str, str] = {
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "image/heic": ".heic",
}


class StorageBackend(Protocol):
    name: str

    def put_object(self, key: str, content: bytes, content_type: str) -> None: ...

    def get_object(self, key: str) -> bytes: ...

    def delete_object(self, key: str) -> None: ...


class LocalStorageBackend:
    name: str = "local"

    def __init__(self, base_dir: str | Path) -> None:
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def _resolve_safe_path(self, key: str) -> Path:
        root = self.base_dir.resolve()
        target = (root / key).resolve()
        if not str(target).startswith(str(root)):
            raise ValueError("Invalid storage key path traversal attempt")
        return target

    def put_object(self, key: str, content: bytes, content_type: str) -> None:
        _ = content_type
        target = self._resolve_safe_path(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)

    def get_object(self, key: str) -> bytes:
        target = self._resolve_safe_path(key)
        if not target.exists():
            raise FileNotFoundError(f"Object {key} not found in local storage")
        return target.read_bytes()

    def delete_object(self, key: str) -> None:
        target = self._resolve_safe_path(key)
        if target.exists():
            target.unlink()


class S3StorageBackend:
    name: str = "s3"

    def __init__(
        self,
        endpoint_url: str | None,
        access_key: str,
        secret_key: str,
        bucket_name: str,
        region: str,
        s3_client: Any | None = None,
    ) -> None:
        self.bucket_name = bucket_name
        self.client = s3_client or boto3.client(
            "s3",
            endpoint_url=endpoint_url,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            region_name=region,
        )

    def put_object(self, key: str, content: bytes, content_type: str) -> None:
        self.client.put_object(
            Bucket=self.bucket_name,
            Key=key,
            Body=content,
            ContentType=content_type,
        )

    def get_object(self, key: str) -> bytes:
        res = self.client.get_object(Bucket=self.bucket_name, Key=key)
        body_bytes: bytes = res["Body"].read()
        return body_bytes

    def delete_object(self, key: str) -> None:
        self.client.delete_object(Bucket=self.bucket_name, Key=key)


_active_backend: StorageBackend | None = None


def get_storage_backend() -> StorageBackend:
    global _active_backend
    if _active_backend is not None:
        return _active_backend

    settings = get_settings()
    if settings.storage_backend == "s3":
        _active_backend = S3StorageBackend(
            endpoint_url=settings.s3_endpoint_url,
            access_key=settings.s3_access_key,
            secret_key=settings.s3_secret_key,
            bucket_name=settings.s3_bucket_name,
            region=settings.s3_region,
        )
    else:
        _active_backend = LocalStorageBackend(settings.local_storage_path)
    return _active_backend


def override_storage_backend(backend: StorageBackend) -> None:
    """Allows test fixtures to inject an isolated local or mock S3 storage backend."""
    global _active_backend
    _active_backend = backend


class PhotoStorageService:
    @staticmethod
    async def upload_photo(
        db: AsyncSession,
        user_id: str,
        filename: str,
        content_type: str,
        content: bytes,
        entry_id: str | None = None,
    ) -> EntryPhotoSchema:
        settings = get_settings()
        mime = content_type.lower().strip()
        if mime not in ALLOWED_IMAGE_MIMES:
            allowed = list(ALLOWED_IMAGE_MIMES)
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail=f"Unsupported image MIME type '{mime}'. Allowed: {allowed}",
            )

        if len(content) == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded image file is empty",
            )

        if len(content) > settings.max_upload_size_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Image exceeds max upload size ({settings.max_upload_size_bytes} bytes)",
            )

        sha256_hash = hashlib.sha256(content).hexdigest()

        # Check SHA-256 deduplication for this user
        stmt = select(EntryPhotoModel).where(
            EntryPhotoModel.user_id == user_id,
            EntryPhotoModel.sha256 == sha256_hash,
            EntryPhotoModel.is_deleted.is_(False),
        )
        existing_photo = (await db.execute(stmt)).scalar_one_or_none()
        if existing_photo is not None:
            if entry_id and not existing_photo.entry_id:
                existing_photo.entry_id = entry_id
                await db.commit()
            return PhotoStorageService._to_schema(existing_photo)

        ext = ALLOWED_IMAGE_MIMES[mime]
        storage_key = f"{user_id}/{sha256_hash[:2]}/{sha256_hash}{ext}"
        backend = get_storage_backend()
        await asyncio.to_thread(backend.put_object, storage_key, content, mime)

        photo_row = EntryPhotoModel(
            user_id=user_id,
            entry_id=entry_id,
            sha256=sha256_hash,
            storage_backend=backend.name,
            storage_key=storage_key,
            original_filename=filename or f"{sha256_hash[:8]}{ext}",
            mime_type=mime,
            size_bytes=len(content),
            created_at=now_ms(),
            is_deleted=False,
        )
        db.add(photo_row)
        await db.commit()
        await db.refresh(photo_row)
        return PhotoStorageService._to_schema(photo_row)

    @staticmethod
    async def get_photo_metadata(
        db: AsyncSession,
        user_id: str,
        photo_id: str,
    ) -> EntryPhotoModel:
        stmt = select(EntryPhotoModel).where(
            EntryPhotoModel.id == photo_id,
            EntryPhotoModel.user_id == user_id,
            EntryPhotoModel.is_deleted.is_(False),
        )
        photo_row = (await db.execute(stmt)).scalar_one_or_none()
        if photo_row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Photo not found",
            )
        return photo_row

    @staticmethod
    async def read_photo_bytes(photo_row: EntryPhotoModel) -> bytes:
        backend = get_storage_backend()
        try:
            return await asyncio.to_thread(backend.get_object, photo_row.storage_key)
        except FileNotFoundError as err:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Photo file missing from storage backend",
            ) from err

    @staticmethod
    async def list_user_photos(
        db: AsyncSession,
        user_id: str,
        entry_id: str | None = None,
    ) -> list[EntryPhotoSchema]:
        stmt = select(EntryPhotoModel).where(
            EntryPhotoModel.user_id == user_id,
            EntryPhotoModel.is_deleted.is_(False),
        )
        if entry_id is not None:
            stmt = stmt.where(EntryPhotoModel.entry_id == entry_id)
        stmt = stmt.order_by(EntryPhotoModel.created_at.desc())
        rows = (await db.execute(stmt)).scalars().all()
        return [PhotoStorageService._to_schema(r) for r in rows]

    @staticmethod
    async def delete_photo(
        db: AsyncSession,
        user_id: str,
        photo_id: str,
    ) -> bool:
        stmt = select(EntryPhotoModel).where(
            EntryPhotoModel.id == photo_id,
            EntryPhotoModel.user_id == user_id,
            EntryPhotoModel.is_deleted.is_(False),
        )
        photo_row = (await db.execute(stmt)).scalar_one_or_none()
        if photo_row is None:
            return False

        photo_row.is_deleted = True
        await db.commit()

        backend = get_storage_backend()
        await asyncio.to_thread(backend.delete_object, photo_row.storage_key)
        return True

    @staticmethod
    def _to_schema(row: EntryPhotoModel) -> EntryPhotoSchema:
        return EntryPhotoSchema(
            id=row.id,
            user_id=row.user_id,
            entry_id=row.entry_id,
            sha256=row.sha256,
            storage_backend=row.storage_backend,
            original_filename=row.original_filename,
            mime_type=row.mime_type,
            size_bytes=row.size_bytes,
            created_at=row.created_at,
            is_deleted=row.is_deleted,
            download_url=f"/api/v1/media/photos/{row.id}",
        )
