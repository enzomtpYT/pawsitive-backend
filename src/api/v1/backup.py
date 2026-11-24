import json
from typing import Any, Literal

from fastapi import (
    APIRouter,
    Body,
    Depends,
    File,
    HTTPException,
    Query,
    Request,
    UploadFile,
    status,
)
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import AuthContext, require_scope
from src.core.config import get_settings
from src.core.database import get_db
from src.schemas.backup import BackupImportSummary, BackupV2Payload
from src.services.backup_service import BackupService

router = APIRouter(prefix="/backup", tags=["Cloud Backup & Restore"])


@router.get("/export", response_model=BackupV2Payload | list[dict[str, Any]])
async def export_backup(
    export_format: Literal["v2", "legacy"] = Query(
        default="v2",
        alias="format",
        description="'v2' for full state envelope or 'legacy' for Pawsitive mobile JSON array",
    ),
    auth: AuthContext = Depends(require_scope("backup:export")),
    db: AsyncSession = Depends(get_db),
) -> BackupV2Payload | list[dict[str, Any]]:
    """Export user backup as either v2 complete snapshot or Pawsitive mobile JSON array."""
    if export_format == "legacy":
        return await BackupService.export_legacy_pawsitive_array(db=db, user_id=auth.user_id)
    return await BackupService.export_v2_backup(db=db, user_id=auth.user_id)


@router.post("/import", response_model=BackupImportSummary)
async def import_backup_json(
    request: Request,
    payload: dict[str, Any] | list[Any] = Body(
        ...,
        description="Accepts either a v2 Backup envelope object or a Pawsitive JSON array",
    ),
    auth: AuthContext = Depends(require_scope("backup:all")),
    db: AsyncSession = Depends(get_db),
) -> BackupImportSummary:
    """Import user backup from JSON payload (auto-detects v2 envelope vs Pawsitive JSON array)."""
    settings = get_settings()
    content_length = request.headers.get("content-length")
    if content_length and int(content_length) > settings.max_backup_size_bytes:
        max_bytes = settings.max_backup_size_bytes
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Backup payload exceeds maximum allowed size ({max_bytes} bytes)",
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
    raw_bytes = await file.read()
    if len(raw_bytes) > settings.max_backup_size_bytes:
        max_size = settings.max_backup_size_bytes
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Backup file exceeds maximum allowed size ({max_size} bytes)",
        )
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
