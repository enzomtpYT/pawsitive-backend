from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import AuthContext, require_scope
from src.core.database import get_db
from src.schemas.sync import UnifiedSyncPushRequest
from src.schemas.taxonomy import (
    CategorySchema,
    CustomPaletteSchema,
    CustomTagSchema,
    ReminderSchema,
    UserSettingsSchema,
)
from src.services.sync_service import SyncService

router = APIRouter(prefix="/settings", tags=["User Settings, Palettes, Taxonomy & Reminders"])


@router.get("", response_model=UserSettingsSchema)
async def get_user_settings(
    auth: AuthContext = Depends(require_scope("settings:read")),
    db: AsyncSession = Depends(get_db),
) -> UserSettingsSchema:
    """Retrieve the user's current appearance and app settings."""
    return await SyncService.get_user_settings(db=db, user_id=auth.user_id)


@router.put("", response_model=UserSettingsSchema)
async def update_user_settings(
    payload: UserSettingsSchema,
    auth: AuthContext = Depends(require_scope("settings:all")),
    db: AsyncSession = Depends(get_db),
) -> UserSettingsSchema:
    """Upsert user preferences (theme_mode, is_amoled, active_palette_id, etc.) via LWW."""
    await SyncService.push_unified(
        db=db,
        user_id=auth.user_id,
        payload=UnifiedSyncPushRequest(settings=payload),
    )
    return await SyncService.get_user_settings(db=db, user_id=auth.user_id)


@router.get("/palettes", response_model=list[CustomPaletteSchema])
async def get_custom_palettes(
    auth: AuthContext = Depends(require_scope("settings:read")),
    db: AsyncSession = Depends(get_db),
) -> list[CustomPaletteSchema]:
    return await SyncService.list_custom_palettes(db=db, user_id=auth.user_id)


@router.post("/palettes", response_model=list[CustomPaletteSchema])
async def upsert_custom_palettes(
    palettes: list[CustomPaletteSchema],
    auth: AuthContext = Depends(require_scope("settings:all")),
    db: AsyncSession = Depends(get_db),
) -> list[CustomPaletteSchema]:
    await SyncService.push_unified(
        db=db,
        user_id=auth.user_id,
        payload=UnifiedSyncPushRequest(custom_palettes=palettes),
    )
    return await SyncService.list_custom_palettes(db=db, user_id=auth.user_id)


@router.get("/categories", response_model=list[CategorySchema])
async def get_categories(
    auth: AuthContext = Depends(require_scope("settings:read")),
    db: AsyncSession = Depends(get_db),
) -> list[CategorySchema]:
    return await SyncService.list_categories(db=db, user_id=auth.user_id)


@router.post("/categories", response_model=list[CategorySchema])
async def upsert_categories(
    categories: list[CategorySchema],
    auth: AuthContext = Depends(require_scope("settings:all")),
    db: AsyncSession = Depends(get_db),
) -> list[CategorySchema]:
    await SyncService.push_unified(
        db=db,
        user_id=auth.user_id,
        payload=UnifiedSyncPushRequest(categories=categories),
    )
    return await SyncService.list_categories(db=db, user_id=auth.user_id)


@router.get("/tags", response_model=list[CustomTagSchema])
async def get_custom_tags(
    auth: AuthContext = Depends(require_scope("settings:read")),
    db: AsyncSession = Depends(get_db),
) -> list[CustomTagSchema]:
    return await SyncService.list_custom_tags(db=db, user_id=auth.user_id)


@router.post("/tags", response_model=list[CustomTagSchema])
async def upsert_custom_tags(
    tags: list[CustomTagSchema],
    auth: AuthContext = Depends(require_scope("settings:all")),
    db: AsyncSession = Depends(get_db),
) -> list[CustomTagSchema]:
    await SyncService.push_unified(
        db=db,
        user_id=auth.user_id,
        payload=UnifiedSyncPushRequest(custom_tags=tags),
    )
    return await SyncService.list_custom_tags(db=db, user_id=auth.user_id)


@router.get("/reminders", response_model=list[ReminderSchema])
async def get_reminders(
    auth: AuthContext = Depends(require_scope("settings:read")),
    db: AsyncSession = Depends(get_db),
) -> list[ReminderSchema]:
    return await SyncService.list_reminders(db=db, user_id=auth.user_id)


@router.post("/reminders", response_model=list[ReminderSchema])
async def upsert_reminders(
    reminders: list[ReminderSchema],
    auth: AuthContext = Depends(require_scope("settings:all")),
    db: AsyncSession = Depends(get_db),
) -> list[ReminderSchema]:
    await SyncService.push_unified(
        db=db,
        user_id=auth.user_id,
        payload=UnifiedSyncPushRequest(reminders=reminders),
    )
    return await SyncService.list_reminders(db=db, user_id=auth.user_id)
