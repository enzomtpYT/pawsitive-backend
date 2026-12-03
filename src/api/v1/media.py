from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    Header,
    HTTPException,
    Query,
    Response,
    UploadFile,
    status,
)
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import AuthContext, require_scope
from src.core.config import get_settings
from src.core.database import get_db
from src.schemas.entry import EntryAudioSchema, EntryPhotoSchema
from src.services.rate_limit_service import rate_limit_ip
from src.services.storage_service import AudioStorageService, PhotoStorageService

router = APIRouter(prefix="/media", tags=["Photo & Media Storage"])


_UPLOAD_CHUNK_SIZE = 64 * 1024


async def _read_upload_capped(file: UploadFile, max_bytes: int) -> bytes:
    """Read an UploadFile in bounded chunks so oversized uploads cannot exhaust memory."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(_UPLOAD_CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Uploaded photo exceeds maximum size ({max_bytes} bytes)",
            )
        chunks.append(chunk)
    return b"".join(chunks)


@router.post(
    "/photos",
    response_model=EntryPhotoSchema,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_ip("media_upload", limit=60, window_seconds=60))],
)
async def upload_entry_photo(
    file: UploadFile = File(...),
    entry_id: str | None = Form(default=None),
    auth: AuthContext = Depends(require_scope("media:all")),
    db: AsyncSession = Depends(get_db),
) -> EntryPhotoSchema:
    """Upload a photo memory (magic-byte validated, EXIF stripped, SHA-256 deduplicated)."""
    settings = get_settings()
    if file.size and file.size > settings.max_upload_size_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded photo exceeds maximum size ({settings.max_upload_size_bytes} bytes)",
        )
    content = await _read_upload_capped(file, settings.max_upload_size_bytes)
    filename = file.filename or "photo.jpg"
    raw_content_type = (file.content_type or "").lower().strip()

    return await PhotoStorageService.upload_photo(
        db=db,
        user_id=auth.user_id,
        filename=filename,
        content_type=raw_content_type,
        content=content,
        entry_id=entry_id,
    )


@router.get("/photos", response_model=list[EntryPhotoSchema])
async def list_entry_photos(
    response: Response,
    entry_id: str | None = Query(default=None),
    cursor: str | None = Query(default=None),
    limit: int | None = Query(default=None, ge=1, le=500),
    auth: AuthContext = Depends(require_scope("media:read")),
    db: AsyncSession = Depends(get_db),
) -> list[EntryPhotoSchema]:
    """List uploaded photo metadata for the authenticated user (optional cursor pagination)."""
    photos, next_cursor = await PhotoStorageService.list_user_photos(
        db=db,
        user_id=auth.user_id,
        entry_id=entry_id,
        cursor=cursor,
        limit=limit,
    )
    if next_cursor is not None:
        response.headers["X-Next-Cursor"] = next_cursor
    return photos


@router.get("/photos/{photo_id}")
async def download_entry_photo(
    photo_id: str,
    if_none_match: str | None = Header(default=None),
    auth: AuthContext = Depends(require_scope("media:read")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Download the binary content of an uploaded photo (supports ETag 304)."""
    photo_row = await PhotoStorageService.get_photo_metadata(
        db=db, user_id=auth.user_id, photo_id=photo_id
    )
    etag = f'"{photo_row.sha256}"'
    headers = {
        "ETag": etag,
        "Cache-Control": "private, max-age=31536000, immutable",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "sandbox",
    }
    if if_none_match and (
        if_none_match.strip() == etag or if_none_match.strip().strip('"') == photo_row.sha256
    ):
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=headers)

    data = await PhotoStorageService.read_photo_bytes(photo_row)
    return Response(
        content=data,
        media_type=photo_row.mime_type,
        headers=headers,
    )


@router.delete("/photos/{photo_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_entry_photo(
    photo_id: str,
    auth: AuthContext = Depends(require_scope("media:all")),
    db: AsyncSession = Depends(get_db),
) -> None:
    """Soft-delete photo metadata and remove object from underlying storage."""
    deleted = await PhotoStorageService.delete_photo(db=db, user_id=auth.user_id, photo_id=photo_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Photo not found")


@router.post(
    "/audio",
    response_model=EntryAudioSchema,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_ip("media_audio_upload", limit=60, window_seconds=60))],
)
async def upload_entry_audio(
    file: UploadFile = File(...),
    entry_id: str | None = Form(default=None),
    duration_ms: int | None = Form(default=None, ge=0, le=3_600_000),
    auth: AuthContext = Depends(require_scope("media:all")),
    db: AsyncSession = Depends(get_db),
) -> EntryAudioSchema:
    """Upload a voice/audio journal memo (WebM/Ogg/M4A/WAV or PAW1 E2EE blob, max 15 MB)."""
    settings = get_settings()
    max_audio = settings.max_audio_upload_size_bytes
    if file.size and file.size > max_audio:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded audio exceeds maximum size ({max_audio} bytes)",
        )
    content = await _read_upload_capped(file, settings.max_audio_upload_size_bytes)
    filename = file.filename or "memo.webm"
    return await AudioStorageService.upload_audio(
        db=db,
        user_id=auth.user_id,
        filename=filename,
        content=content,
        entry_id=entry_id,
        duration_ms=duration_ms,
    )


@router.get("/audio", response_model=list[EntryAudioSchema])
async def list_entry_audio(
    response: Response,
    entry_id: str | None = Query(default=None),
    cursor: str | None = Query(default=None),
    limit: int | None = Query(default=None, ge=1, le=500),
    auth: AuthContext = Depends(require_scope("media:read")),
    db: AsyncSession = Depends(get_db),
) -> list[EntryAudioSchema]:
    """List uploaded voice memo metadata for the authenticated user."""
    items, next_cursor = await AudioStorageService.list_user_audio(
        db=db,
        user_id=auth.user_id,
        entry_id=entry_id,
        cursor=cursor,
        limit=limit,
    )
    if next_cursor is not None:
        response.headers["X-Next-Cursor"] = next_cursor
    return items


@router.get("/audio/{audio_id}")
async def download_entry_audio(
    audio_id: str,
    if_none_match: str | None = Header(default=None),
    auth: AuthContext = Depends(require_scope("media:read")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Download the binary content of an uploaded voice memo (supports ETag 304)."""
    row = await AudioStorageService.get_audio_metadata(
        db=db, user_id=auth.user_id, audio_id=audio_id
    )
    etag = f'"{row.sha256}"'
    headers = {
        "ETag": etag,
        "Cache-Control": "private, max-age=31536000, immutable",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "sandbox",
    }
    if if_none_match and (
        if_none_match.strip() == etag or if_none_match.strip().strip('"') == row.sha256
    ):
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=headers)

    data = await AudioStorageService.read_audio_bytes(row)
    return Response(content=data, media_type=row.mime_type, headers=headers)


@router.delete("/audio/{audio_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_entry_audio(
    audio_id: str,
    auth: AuthContext = Depends(require_scope("media:all")),
    db: AsyncSession = Depends(get_db),
) -> None:
    """Soft-delete audio metadata and remove object from underlying storage."""
    deleted = await AudioStorageService.delete_audio(db=db, user_id=auth.user_id, audio_id=audio_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audio memo not found")
