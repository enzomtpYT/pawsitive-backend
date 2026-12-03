import asyncio
import hashlib
from pathlib import Path
from typing import Any, Protocol

import boto3
from botocore.exceptions import ClientError
from fastapi import HTTPException, status
from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.config import get_settings
from src.core.security import now_ms
from src.models.entry import EntryAudioModel, EntryPhotoModel
from src.schemas.entry import EntryAudioSchema, EntryPhotoSchema

ALLOWED_IMAGE_MIMES: dict[str, str] = {
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "image/heic": ".heic",
    "application/octet-stream": ".paw1",
}

ALLOWED_AUDIO_MIMES: dict[str, str] = {
    "audio/webm": ".webm",
    "audio/ogg": ".ogg",
    "audio/mp4": ".m4a",
    "audio/wav": ".wav",
    "application/octet-stream": ".paw1",
}

_HEIC_BRANDS = frozenset({b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1"})
_MP4_AUDIO_BRANDS = frozenset(
    {b"M4A ", b"M4B ", b"mp41", b"mp42", b"isom", b"iso2", b"3gp4", b"3gp5", b"qt  ", b"dash"}
)
_PAW1_MIN_BYTES = 4 + 12 + 16  # magic + 12-byte GCM IV + 16-byte GCM tag


def sniff_audio_mime(content: bytes) -> str | None:
    """Strictly determine audio MIME type from magic bytes (WebM, Ogg/Opus, M4A/MP4, WAV, PAW1)."""
    if len(content) >= _PAW1_MIN_BYTES and content.startswith(b"PAW1"):
        return "application/octet-stream"
    if content.startswith(b"\x1a\x45\xdf\xa3"):
        return "audio/webm"
    if content.startswith(b"OggS"):
        return "audio/ogg"
    if len(content) >= 12 and content.startswith(b"RIFF") and content[8:12] == b"WAVE":
        return "audio/wav"
    if len(content) >= 12 and content[4:8] == b"ftyp" and content[8:12] in _MP4_AUDIO_BRANDS:
        return "audio/mp4"
    return None


def sniff_media_mime(content: bytes) -> str | None:
    """Strictly determine media MIME type from file magic bytes (never trusting client headers)."""
    if len(content) >= _PAW1_MIN_BYTES and content.startswith(b"PAW1"):
        return "application/octet-stream"
    if content.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if content.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if len(content) >= 12 and content.startswith(b"RIFF") and content[8:12] == b"WEBP":
        return "image/webp"
    if len(content) >= 12 and content[4:8] == b"ftyp" and content[8:12] in _HEIC_BRANDS:
        return "image/heic"
    return None


def _strip_jpeg_metadata(data: bytes) -> bytes:
    if not data.startswith(b"\xff\xd8"):
        return data
    out = bytearray(b"\xff\xd8")
    pos = 2
    modified = False
    n = len(data)
    while pos < n:
        if data[pos] != 0xFF:
            return data
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1
        if marker == 0xD9:  # EOI
            out.extend(b"\xff\xd9")
            break
        if marker == 0xDA:  # SOS - image scan follows until EOI
            out.extend(b"\xff\xda")
            out.extend(data[pos:])
            break
        if (0xD0 <= marker <= 0xD8) or marker == 0x01:
            out.extend(bytes([0xFF, marker]))
            continue
        if pos + 2 > n:
            return data
        seg_len = int.from_bytes(data[pos : pos + 2], "big")
        if seg_len < 2 or pos + seg_len > n:
            return data
        # Drop APP1 (EXIF/GPS/XMP), APP13 (IPTC/Photoshop), and COM (Comment)
        if marker in (0xE1, 0xED, 0xFE):
            modified = True
        else:
            out.extend(bytes([0xFF, marker]))
            out.extend(data[pos : pos + seg_len])
        pos += seg_len
    return bytes(out) if modified else data


def _strip_png_metadata(data: bytes) -> bytes:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return data
    out = bytearray(data[:8])
    pos = 8
    n = len(data)
    modified = False
    strip_chunks = frozenset({b"eXIf", b"tEXt", b"zTXt", b"iTXt", b"tIME"})
    while pos + 12 <= n:
        chunk_len = int.from_bytes(data[pos : pos + 4], "big")
        chunk_type = data[pos + 4 : pos + 8]
        chunk_end = pos + 12 + chunk_len
        if chunk_end > n:
            return data
        if chunk_type in strip_chunks:
            modified = True
        else:
            out.extend(data[pos:chunk_end])
        pos = chunk_end
        if chunk_type == b"IEND":
            break
    return bytes(out) if modified else data


def _strip_webp_metadata(data: bytes) -> bytes:
    if len(data) < 12 or not data.startswith(b"RIFF") or data[8:12] != b"WEBP":
        return data
    chunks: list[tuple[bytes, bytes]] = []
    pos = 12
    n = len(data)
    modified = False
    while pos + 8 <= n:
        fourcc = data[pos : pos + 4]
        chunk_size = int.from_bytes(data[pos + 4 : pos + 8], "little")
        payload_start = pos + 8
        payload_end = payload_start + chunk_size
        if payload_end > n:
            return data
        if fourcc in (b"EXIF", b"XMP "):
            modified = True
        else:
            chunks.append((fourcc, data[payload_start:payload_end]))
        pos = payload_end + (chunk_size % 2)
    if not modified:
        return data

    body = bytearray(b"WEBP")
    for idx, (fourcc, payload) in enumerate(chunks):
        if idx == 0 and fourcc == b"VP8X" and len(payload) >= 1:
            # Clear EXIF (bit 3 = 0x08) and XMP (bit 2 = 0x04) flags
            payload = bytes([payload[0] & ~0x0C]) + payload[1:]
        body.extend(fourcc)
        body.extend(len(payload).to_bytes(4, "little"))
        body.extend(payload)
        if len(payload) % 2 == 1:
            body.append(0)
    return b"RIFF" + len(body).to_bytes(4, "little") + bytes(body)


def strip_image_metadata(content: bytes, mime: str) -> bytes:
    """Strip EXIF/GPS/XMP/IPTC metadata from plaintext images; leave E2EE blobs untouched."""
    if mime == "image/jpeg":
        return _strip_jpeg_metadata(content)
    if mime == "image/png":
        return _strip_png_metadata(content)
    if mime == "image/webp":
        return _strip_webp_metadata(content)
    return content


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
        try:
            target.relative_to(root)
        except ValueError as err:
            raise ValueError("Invalid storage key path traversal attempt") from err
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
        try:
            res = self.client.get_object(Bucket=self.bucket_name, Key=key)
        except ClientError as err:
            code = str(err.response.get("Error", {}).get("Code", ""))
            if code in ("NoSuchKey", "404", "NotFound"):
                raise FileNotFoundError(f"Object {key} not found in S3 storage") from err
            raise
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
        _ = content_type
        settings = get_settings()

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

        # H3: Strictly verify magic bytes; never trust client Content-Type or filename extension
        detected_mime = sniff_media_mime(content)
        if detected_mime is None or detected_mime not in ALLOWED_IMAGE_MIMES:
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail=(
                    "Unsupported or invalid media file content. Expected JPEG, PNG, WebP, "
                    "HEIC, or PAW1 encrypted blob."
                ),
            )

        # Strip EXIF/GPS/XMP/IPTC metadata from plaintext photos before hashing & storing
        cleaned_content = strip_image_metadata(content, detected_mime)
        mime = detected_mime

        sha256_hash = hashlib.sha256(cleaned_content).hexdigest()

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
        await asyncio.to_thread(backend.put_object, storage_key, cleaned_content, mime)

        photo_row = EntryPhotoModel(
            user_id=user_id,
            entry_id=entry_id,
            sha256=sha256_hash,
            storage_backend=backend.name,
            storage_key=storage_key,
            original_filename=filename or f"{sha256_hash[:8]}{ext}",
            mime_type=mime,
            size_bytes=len(cleaned_content),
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
        cursor: str | None = None,
        limit: int | None = None,
    ) -> tuple[list[EntryPhotoSchema], str | None]:
        stmt = select(EntryPhotoModel).where(
            EntryPhotoModel.user_id == user_id,
            EntryPhotoModel.is_deleted.is_(False),
        )
        if entry_id is not None:
            stmt = stmt.where(EntryPhotoModel.entry_id == entry_id)
        if cursor is not None:
            try:
                ts_part, photo_id = cursor.split(":", 1)
                cursor_ts = int(ts_part)
                if not photo_id:
                    raise ValueError("Empty cursor id")
            except ValueError as err:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Malformed photo pagination cursor",
                ) from err
            stmt = stmt.where(
                or_(
                    EntryPhotoModel.created_at < cursor_ts,
                    and_(
                        EntryPhotoModel.created_at == cursor_ts,
                        EntryPhotoModel.id < photo_id,
                    ),
                )
            )
        stmt = stmt.order_by(EntryPhotoModel.created_at.desc(), EntryPhotoModel.id.desc())
        if limit is not None:
            stmt = stmt.limit(limit + 1)

        rows = list((await db.execute(stmt)).scalars().all())
        next_cursor: str | None = None
        if limit is not None and len(rows) > limit:
            rows = rows[:limit]
            last = rows[-1]
            next_cursor = f"{last.created_at}:{last.id}"
        return [PhotoStorageService._to_schema(r) for r in rows], next_cursor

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


class AudioStorageService:
    @staticmethod
    async def upload_audio(
        db: AsyncSession,
        user_id: str,
        filename: str,
        content: bytes,
        entry_id: str | None = None,
        duration_ms: int | None = None,
    ) -> EntryAudioSchema:
        settings = get_settings()
        if len(content) == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded audio file is empty",
            )
        if len(content) > settings.max_audio_upload_size_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=(
                    f"Audio exceeds max upload size ({settings.max_audio_upload_size_bytes} bytes)"
                ),
            )

        detected_mime = sniff_audio_mime(content)
        if detected_mime is None or detected_mime not in ALLOWED_AUDIO_MIMES:
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail=(
                    "Unsupported or invalid audio file content. Expected WebM, Ogg/Opus, "
                    "M4A/MP4, WAV, or PAW1 encrypted blob."
                ),
            )

        sha256_hash = hashlib.sha256(content).hexdigest()
        stmt = select(EntryAudioModel).where(
            EntryAudioModel.user_id == user_id,
            EntryAudioModel.sha256 == sha256_hash,
            EntryAudioModel.is_deleted.is_(False),
        )
        existing = (await db.execute(stmt)).scalar_one_or_none()
        if existing is not None:
            changed = False
            if entry_id and not existing.entry_id:
                existing.entry_id = entry_id
                changed = True
            if duration_ms is not None and existing.duration_ms is None:
                existing.duration_ms = duration_ms
                changed = True
            if changed:
                await db.commit()
            return AudioStorageService._to_schema(existing)

        ext = ALLOWED_AUDIO_MIMES[detected_mime]
        storage_key = f"{user_id}/audio/{sha256_hash[:2]}/{sha256_hash}{ext}"
        backend = get_storage_backend()
        await asyncio.to_thread(backend.put_object, storage_key, content, detected_mime)

        row = EntryAudioModel(
            user_id=user_id,
            entry_id=entry_id,
            sha256=sha256_hash,
            storage_backend=backend.name,
            storage_key=storage_key,
            original_filename=filename or f"{sha256_hash[:8]}{ext}",
            mime_type=detected_mime,
            size_bytes=len(content),
            duration_ms=duration_ms,
            created_at=now_ms(),
            is_deleted=False,
        )
        db.add(row)
        await db.commit()
        await db.refresh(row)
        return AudioStorageService._to_schema(row)

    @staticmethod
    async def get_audio_metadata(
        db: AsyncSession,
        user_id: str,
        audio_id: str,
    ) -> EntryAudioModel:
        stmt = select(EntryAudioModel).where(
            EntryAudioModel.id == audio_id,
            EntryAudioModel.user_id == user_id,
            EntryAudioModel.is_deleted.is_(False),
        )
        row = (await db.execute(stmt)).scalar_one_or_none()
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Audio memo not found",
            )
        return row

    @staticmethod
    async def read_audio_bytes(row: EntryAudioModel) -> bytes:
        backend = get_storage_backend()
        try:
            return await asyncio.to_thread(backend.get_object, row.storage_key)
        except FileNotFoundError as err:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Audio file missing from storage backend",
            ) from err

    @staticmethod
    async def list_user_audio(
        db: AsyncSession,
        user_id: str,
        entry_id: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> tuple[list[EntryAudioSchema], str | None]:
        stmt = select(EntryAudioModel).where(
            EntryAudioModel.user_id == user_id,
            EntryAudioModel.is_deleted.is_(False),
        )
        if entry_id is not None:
            stmt = stmt.where(EntryAudioModel.entry_id == entry_id)
        if cursor is not None:
            try:
                ts_part, audio_id = cursor.split(":", 1)
                cursor_ts = int(ts_part)
                if not audio_id:
                    raise ValueError("Empty cursor id")
            except ValueError as err:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Malformed audio pagination cursor",
                ) from err
            stmt = stmt.where(
                or_(
                    EntryAudioModel.created_at < cursor_ts,
                    and_(
                        EntryAudioModel.created_at == cursor_ts,
                        EntryAudioModel.id < audio_id,
                    ),
                )
            )
        stmt = stmt.order_by(EntryAudioModel.created_at.desc(), EntryAudioModel.id.desc())
        if limit is not None:
            stmt = stmt.limit(limit + 1)

        rows = list((await db.execute(stmt)).scalars().all())
        next_cursor: str | None = None
        if limit is not None and len(rows) > limit:
            rows = rows[:limit]
            last = rows[-1]
            next_cursor = f"{last.created_at}:{last.id}"
        return [AudioStorageService._to_schema(r) for r in rows], next_cursor

    @staticmethod
    async def delete_audio(
        db: AsyncSession,
        user_id: str,
        audio_id: str,
    ) -> bool:
        stmt = select(EntryAudioModel).where(
            EntryAudioModel.id == audio_id,
            EntryAudioModel.user_id == user_id,
            EntryAudioModel.is_deleted.is_(False),
        )
        row = (await db.execute(stmt)).scalar_one_or_none()
        if row is None:
            return False

        row.is_deleted = True
        await db.commit()

        backend = get_storage_backend()
        await asyncio.to_thread(backend.delete_object, row.storage_key)
        return True

    @staticmethod
    def _to_schema(row: EntryAudioModel) -> EntryAudioSchema:
        return EntryAudioSchema(
            id=row.id,
            user_id=row.user_id,
            entry_id=row.entry_id,
            sha256=row.sha256,
            storage_backend=row.storage_backend,
            original_filename=row.original_filename,
            mime_type=row.mime_type,
            size_bytes=row.size_bytes,
            duration_ms=row.duration_ms,
            created_at=row.created_at,
            is_deleted=row.is_deleted,
            download_url=f"/api/v1/media/audio/{row.id}",
        )
