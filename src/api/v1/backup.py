import json
from typing import Literal

from fastapi import (
    APIRouter,
    Depends,
    File,
    HTTPException,
    Query,
    Request,
    UploadFile,
    status,
)
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import AuthContext, require_scope
from src.core.config import get_settings
from src.core.database import get_db
from src.schemas.backup import BackupImportSummary
from src.services.backup_service import BackupService

router = APIRouter(prefix="/backup", tags=["Cloud Backup & Restore"])

_BACKUP_CHUNK_SIZE = 64 * 1024


async def _read_upload_capped(file: UploadFile, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(_BACKUP_CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Backup file exceeds maximum allowed size ({max_bytes} bytes)",
            )
        chunks.append(chunk)
    return b"".join(chunks)


@router.get("/export")
async def export_backup(
    export_format: Literal["v2", "legacy"] = Query(
        default="v2",
        alias="format",
        description="'v2' for full state envelope or 'legacy' for Pawsitive mobile JSON array",
    ),
    auth: AuthContext = Depends(require_scope("backup:export")),
    db: AsyncSession = Depends(get_db),
) -> StreamingResponse:
    """Stream user backup as either v2 complete snapshot or Pawsitive mobile JSON array."""
    stream = (
        BackupService.stream_legacy_backup_json(db=db, user_id=auth.user_id)
        if export_format == "legacy"
        else BackupService.stream_v2_backup_json(db=db, user_id=auth.user_id)
    )
    return StreamingResponse(
        stream,
        media_type="application/json",
        headers={"Cache-Control": "no-store"},
    )


@router.post("/import", response_model=BackupImportSummary)
async def import_backup_json(
    request: Request,
    auth: AuthContext = Depends(require_scope("backup:all")),
    db: AsyncSession = Depends(get_db),
) -> BackupImportSummary:
    """Import user backup from JSON payload (auto-detects v2 envelope vs Pawsitive JSON array)."""
    settings = get_settings()
    max_bytes = settings.max_backup_size_bytes
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared_len = int(content_length)
        except ValueError as err:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Malformed Content-Length header",
            ) from err
        if declared_len < 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Malformed Content-Length header",
            )
        if declared_len > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Backup payload exceeds maximum allowed size ({max_bytes} bytes)",
            )

    # Stream-cap raw request body before JSON parsing to prevent memory DoS
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Backup payload exceeds maximum allowed size ({max_bytes} bytes)",
            )
        chunks.append(chunk)
    raw_body = b"".join(chunks)

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON backup payload",
        ) from err

    if not isinstance(payload, dict | list):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Backup JSON root must be an object (v2) or array (Pawsitive legacy)",
        )

    return await BackupService.import_backup_data(db=db, user_id=auth.user_id, raw_data=payload)


@router.post("/import/file", response_model=BackupImportSummary)
async def import_backup_file(
    file: UploadFile = File(...),
    auth: AuthContext = Depends(require_scope("backup:all")),
    db: AsyncSession = Depends(get_db),
) -> BackupImportSummary:
    """Upload a PAWSITIVE-BACKUP-*.json or v2 backup file via multipart form-data."""
    settings = get_settings()
    if file.size and file.size > settings.max_backup_size_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=(
                f"Backup file exceeds maximum allowed size ({settings.max_backup_size_bytes} bytes)"
            ),
        )
    raw_bytes = await _read_upload_capped(file, settings.max_backup_size_bytes)
    try:
        decoded = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON file content",
        ) from err

    if not isinstance(decoded, dict | list):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Backup JSON root must be an object (v2) or array (Pawsitive legacy)",
        )

    return await BackupService.import_backup_data(db=db, user_id=auth.user_id, raw_data=decoded)
