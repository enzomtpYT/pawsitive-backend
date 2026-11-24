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
from src.schemas.entry import EntryPhotoSchema
from src.services.storage_service import PhotoStorageService

router = APIRouter(prefix="/media", tags=["Photo & Media Storage"])


@router.post(
    "/photos",
    response_model=EntryPhotoSchema,
    status_code=status.HTTP_201_CREATED,
)
async def upload_entry_photo(
    file: UploadFile = File(...),
    entry_id: str | None = Form(default=None),
    auth: AuthContext = Depends(require_scope("media:all")),
    db: AsyncSession = Depends(get_db),
) -> EntryPhotoSchema:
    """Upload a photo memory (with SHA-256 deduplication and pluggable Local/S3 storage)."""
    settings = get_settings()
    if file.size and file.size > settings.max_upload_size_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded photo exceeds maximum size ({settings.max_upload_size_bytes} bytes)",
        )
    content = await file.read()
    filename = file.filename or "photo.jpg"
    raw_content_type = (file.content_type or "").lower().strip()

    # If generic or octet-stream, infer from extension or magic bytes
    if not raw_content_type or raw_content_type in (
        "application/octet-stream",
        "application/binary",
    ):
        lower_name = filename.lower()
        if lower_name.endswith((".jpg", ".jpeg")):
            content_type = "image/jpeg"
        elif lower_name.endswith(".png"):
            content_type = "image/png"
        elif lower_name.endswith(".webp"):
            content_type = "image/webp"
        elif lower_name.endswith((".heic", ".heif")):
            content_type = "image/heic"
        elif content.startswith(b"\xff\xd8\xff"):
            content_type = "image/jpeg"
        elif content.startswith(b"\x89PNG\r\n\x1a\n"):
            content_type = "image/png"
        elif content.startswith(b"RIFF") and len(content) > 12 and content[8:12] == b"WEBP":
            content_type = "image/webp"
        else:
            content_type = raw_content_type or "image/jpeg"
    else:
        content_type = raw_content_type

    return await PhotoStorageService.upload_photo(
        db=db,
        user_id=auth.user_id,
        filename=filename,
        content_type=content_type,
        content=content,
        entry_id=entry_id,
    )


@router.get("/photos", response_model=list[EntryPhotoSchema])
async def list_entry_photos(
    entry_id: str | None = Query(default=None),
    auth: AuthContext = Depends(require_scope("media:all")),
    db: AsyncSession = Depends(get_db),
) -> list[EntryPhotoSchema]:
    """List uploaded photo metadata for the authenticated user."""
    return await PhotoStorageService.list_user_photos(
        db=db, user_id=auth.user_id, entry_id=entry_id
    )


@router.get("/photos/{photo_id}")
async def download_entry_photo(
    photo_id: str,
    if_none_match: str | None = Header(default=None),
    auth: AuthContext = Depends(require_scope("media:all")),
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
