from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import AuthContext, require_scope
from src.core.database import get_db
from src.models.taxonomy import (
    CategoryModel,
    CustomPaletteModel,
    CustomTagModel,
    ReminderModel,
)
from src.models.user import UserSettings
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
    auth: AuthContext = Depends(require_scope("settings:all")),
    db: AsyncSession = Depends(get_db),
) -> UserSettingsSchema:
    """Retrieve the user's current appearance and app settings."""
    row = await db.get(UserSettings, auth.user_id)
    if row is None:
        return UserSettingsSchema()
    return UserSettingsSchema.model_validate(row)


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
    row = await db.get(UserSettings, auth.user_id)
    return UserSettingsSchema.model_validate(row) if row is not None else payload


@router.get("/palettes", response_model=list[CustomPaletteSchema])
async def get_custom_palettes(
    auth: AuthContext = Depends(require_scope("settings:all")),
    db: AsyncSession = Depends(get_db),
) -> list[CustomPaletteSchema]:
    stmt = select(CustomPaletteModel).where(
        CustomPaletteModel.user_id == auth.user_id,
        CustomPaletteModel.is_deleted.is_(False),
    )
    rows = (await db.execute(stmt)).scalars().all()
    return [CustomPaletteSchema.model_validate(r) for r in rows]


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
    return await get_custom_palettes(auth=auth, db=db)


@router.get("/categories", response_model=list[CategorySchema])
async def get_categories(
    auth: AuthContext = Depends(require_scope("settings:all")),
    db: AsyncSession = Depends(get_db),
) -> list[CategorySchema]:
    stmt = (
        select(CategoryModel)
        .where(CategoryModel.user_id == auth.user_id, CategoryModel.is_deleted.is_(False))
        .order_by(CategoryModel.sort_order.asc())
    )
    rows = (await db.execute(stmt)).scalars().all()
    return [CategorySchema.model_validate(r) for r in rows]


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
    return await get_categories(auth=auth, db=db)


@router.get("/tags", response_model=list[CustomTagSchema])
async def get_custom_tags(
    auth: AuthContext = Depends(require_scope("settings:all")),
    db: AsyncSession = Depends(get_db),
) -> list[CustomTagSchema]:
    stmt = select(CustomTagModel).where(
        CustomTagModel.user_id == auth.user_id,
        CustomTagModel.is_deleted.is_(False),
    )
    rows = (await db.execute(stmt)).scalars().all()
    return [CustomTagSchema.model_validate(r) for r in rows]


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
    return await get_custom_tags(auth=auth, db=db)


@router.get("/reminders", response_model=list[ReminderSchema])
async def get_reminders(
    auth: AuthContext = Depends(require_scope("settings:all")),
    db: AsyncSession = Depends(get_db),
) -> list[ReminderSchema]:
    stmt = select(ReminderModel).where(
        ReminderModel.user_id == auth.user_id,
        ReminderModel.is_deleted.is_(False),
    )
    rows = (await db.execute(stmt)).scalars().all()
    return [ReminderSchema.model_validate(r) for r in rows]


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
    return await get_reminders(auth=auth, db=db)
