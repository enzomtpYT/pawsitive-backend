from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import AuthContext, require_scope
from src.core.database import get_db
from src.schemas.sync import (
    EntryPullResponse,
    EntryPushRequest,
    EntryPushResponse,
    SyncStatusResponse,
    UnifiedSyncPullResponse,
    UnifiedSyncPushRequest,
    UnifiedSyncPushResponse,
)
from src.services.sync_service import SyncService

router = APIRouter(prefix="/sync", tags=["LWW Delta Synchronization"])


@router.post("/entries/push", response_model=EntryPushResponse)
async def push_entries(
    payload: EntryPushRequest,
    auth: AuthContext = Depends(require_scope("sync:write")),
    db: AsyncSession = Depends(get_db),
) -> EntryPushResponse:
    """Batch push DayEntries with Last-Write-Wins (LWW) conflict resolution."""
    return await SyncService.push_entries(db=db, user_id=auth.user_id, payload=payload)


@router.get("/entries/pull", response_model=EntryPullResponse)
async def pull_entries(
    since: int = Query(
        default=0, ge=0, le=253402300799000, description="Pull entries modified since epoch ms"
    ),
    auth: AuthContext = Depends(require_scope("sync:read")),
    db: AsyncSession = Depends(get_db),
) -> EntryPullResponse:
    """Pull DayEntries modified since the given epoch millisecond timestamp."""
    return await SyncService.pull_entries(db=db, user_id=auth.user_id, since=since)


@router.post("/push", response_model=UnifiedSyncPushResponse)
async def push_unified_state(
    payload: UnifiedSyncPushRequest,
    auth: AuthContext = Depends(require_scope("sync:write")),
    db: AsyncSession = Depends(get_db),
) -> UnifiedSyncPushResponse:
    """Unified LWW batch push across entries, categories, tags, palettes, reminders & settings."""
    return await SyncService.push_unified(db=db, user_id=auth.user_id, payload=payload)


@router.get("/pull", response_model=UnifiedSyncPullResponse)
async def pull_unified_state(
    since: int = Query(
        default=0,
        ge=0,
        le=253402300799000,
        description="Pull all entities modified since epoch ms",
    ),
    cursor: str | None = Query(
        default=None,
        description="Opaque pagination cursor returned by a previous paginated pull",
    ),
    limit: int | None = Query(
        default=None,
        ge=1,
        le=5000,
        description="Optional max entries per page (omit for full pull)",
    ),
    auth: AuthContext = Depends(require_scope("sync:read")),
    db: AsyncSession = Depends(get_db),
) -> UnifiedSyncPullResponse:
    """Unified LWW pull for entries, categories, custom tags, palettes, reminders & settings."""
    return await SyncService.pull_unified(
        db=db, user_id=auth.user_id, since=since, cursor=cursor, limit=limit
    )


@router.get("/status", response_model=SyncStatusResponse)
async def get_sync_status(
    since: int = Query(
        default=0, ge=0, le=253402300799000, description="Client's last sync timestamp cursor"
    ),
    auth: AuthContext = Depends(require_scope("sync:read")),
    db: AsyncSession = Depends(get_db),
) -> SyncStatusResponse:
    """Check if any user entities have changed on the server since client cursor."""
    return await SyncService.check_status(db=db, user_id=auth.user_id, since=since)
