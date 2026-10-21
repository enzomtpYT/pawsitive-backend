from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.security import now_ms
from src.models.entry import DayEntryModel
from src.models.taxonomy import (
    CategoryModel,
    CustomPaletteModel,
    CustomTagModel,
    ReminderModel,
)
from src.models.user import UserSettings
from src.schemas.entry import DayEntrySchema
from src.schemas.sync import (
    EntryPullResponse,
    EntryPushRequest,
    EntryPushResponse,
    SyncStatusResponse,
    UnifiedSyncPullResponse,
    UnifiedSyncPushRequest,
    UnifiedSyncPushResponse,
)
from src.schemas.taxonomy import (
    CategorySchema,
    CustomPaletteSchema,
    CustomTagSchema,
    ReminderSchema,
    UserSettingsSchema,
)
from src.services.e2ee_service import E2eeService

# Pull cursors are rewound by this window so rows committed by a concurrent push
# (whose `synced_at` was stamped just before the pull started) are never skipped.
# Re-downloading a handful of rows is harmless because LWW application is idempotent.
SYNC_OVERLAP_MS = 5_000

ENTRY_FIELDS = (
    "date",
    "score",
    "scores",
    "palette_id",
    "notes",
    "tags",
    "emotions",
    "habits",
    "images",
    "updated_at",
    "is_deleted",
    "is_encrypted",
    "payload",
)
CATEGORY_FIELDS = ("name", "type", "unit", "sort_order", "updated_at", "is_deleted")
TAG_FIELDS = ("category_id", "name", "updated_at", "is_deleted")
PALETTE_FIELDS = ("name", "colors", "is_custom", "updated_at", "is_deleted")
REMINDER_FIELDS = ("hour", "minute", "message", "is_enabled", "updated_at", "is_deleted")
SETTINGS_FIELDS = (
    "theme_mode",
    "is_amoled",
    "active_palette_id",
    "biometric_lock_enabled",
    "extra_prefs",
    "updated_at",
)


def _apply_lww(existing: Any, incoming: Any, fields: tuple[str, ...], stamp: int) -> bool:
    """Apply Last-Write-Wins between a stored row and an incoming client record.

    - Incoming newer: copy its fields onto the stored row.
    - Stored equal: copy only if values changed.
    - Stored newer: keep the stored row.
    """
    if incoming.updated_at > existing.updated_at:  # type: ignore[attr-defined]
        for field in fields:
            setattr(existing, field, getattr(incoming, field))
        existing.synced_at = stamp  # type: ignore[attr-defined]
        return True
    elif incoming.updated_at == existing.updated_at:  # type: ignore[attr-defined]
        changed = False
        for field in fields:
            if getattr(existing, field) != getattr(incoming, field):
                setattr(existing, field, getattr(incoming, field))
                changed = True
        if changed:
            existing.synced_at = stamp  # type: ignore[attr-defined]
            return True
        return False
    return False


class SyncService:
    @staticmethod
    async def push_entries(
        db: AsyncSession,
        user_id: str,
        payload: EntryPushRequest,
    ) -> EntryPushResponse:
        synced_ids = await SyncService._upsert_entries(db, user_id, payload.entries, now_ms())
        await db.commit()
        return EntryPushResponse(status="ok", synced_ids=synced_ids, server_timestamp=now_ms())

    @staticmethod
    async def pull_entries(db: AsyncSession, user_id: str, since: int = 0) -> EntryPullResponse:
        current_time = now_ms()
        effective_since = max(0, since - SYNC_OVERLAP_MS) if since > 0 else 0
        stmt = (
            select(DayEntryModel)
            .where(DayEntryModel.user_id == user_id, DayEntryModel.synced_at > effective_since)
            .order_by(DayEntryModel.date.asc())
        )
        rows = (await db.execute(stmt)).scalars().all()
        return EntryPullResponse(
            entries=[DayEntrySchema.model_validate(r) for r in rows],
            server_timestamp=current_time,
        )

    @staticmethod
    async def push_unified(
        db: AsyncSession,
        user_id: str,
        payload: UnifiedSyncPushRequest,
    ) -> UnifiedSyncPushResponse:
        stamp = now_ms()
        # Categories first so tags/entries pushed in the same batch can reference them
        synced_cat_ids = await SyncService._upsert_simple(
            db, user_id, CategoryModel, payload.categories, CATEGORY_FIELDS, stamp
        )
        synced_tag_ids = await SyncService._upsert_tags(db, user_id, payload.custom_tags, stamp)
        synced_pal_ids = await SyncService._upsert_simple(
            db, user_id, CustomPaletteModel, payload.custom_palettes, PALETTE_FIELDS, stamp
        )
        synced_rem_ids = await SyncService._upsert_simple(
            db, user_id, ReminderModel, payload.reminders, REMINDER_FIELDS, stamp
        )
        synced_entry_ids = await SyncService._upsert_entries(db, user_id, payload.entries, stamp)

        settings_synced = False
        if payload.settings is not None:
            settings_synced = await SyncService._upsert_settings(
                db, user_id, payload.settings, stamp
            )

        await db.commit()
        total_entries_stmt = (
            select(func.count())
            .select_from(DayEntryModel)
            .where(DayEntryModel.user_id == user_id, DayEntryModel.is_deleted.is_(False))
        )
        total_server_entries = int((await db.execute(total_entries_stmt)).scalar_one() or 0)
        return UnifiedSyncPushResponse(
            status="ok",
            synced_entry_ids=synced_entry_ids,
            synced_category_ids=synced_cat_ids,
            synced_tag_ids=synced_tag_ids,
            synced_palette_ids=synced_pal_ids,
            synced_reminder_ids=synced_rem_ids,
            settings_synced=settings_synced,
            total_server_entries=total_server_entries,
            server_timestamp=now_ms(),
        )

    @staticmethod
    async def pull_unified(
        db: AsyncSession,
        user_id: str,
        since: int = 0,
    ) -> UnifiedSyncPullResponse:
        current_time = now_ms()
        effective_since = max(0, since - SYNC_OVERLAP_MS) if since > 0 else 0

        entries_stmt = (
            select(DayEntryModel)
            .where(DayEntryModel.user_id == user_id, DayEntryModel.synced_at > effective_since)
            .order_by(DayEntryModel.date.asc())
        )
        cats_stmt = (
            select(CategoryModel)
            .where(CategoryModel.user_id == user_id, CategoryModel.synced_at > effective_since)
            .order_by(CategoryModel.sort_order.asc())
        )
        tags_stmt = select(CustomTagModel).where(
            CustomTagModel.user_id == user_id, CustomTagModel.synced_at > effective_since
        )
        pals_stmt = select(CustomPaletteModel).where(
            CustomPaletteModel.user_id == user_id, CustomPaletteModel.synced_at > effective_since
        )
        rems_stmt = select(ReminderModel).where(
            ReminderModel.user_id == user_id, ReminderModel.synced_at > effective_since
        )
        settings_stmt = select(UserSettings).where(
            UserSettings.user_id == user_id, UserSettings.synced_at > effective_since
        )
        total_entries_stmt = (
            select(func.count())
            .select_from(DayEntryModel)
            .where(DayEntryModel.user_id == user_id, DayEntryModel.is_deleted.is_(False))
        )

        settings_row = (await db.execute(settings_stmt)).scalar_one_or_none()
        total_server_entries = int((await db.execute(total_entries_stmt)).scalar_one() or 0)
        return UnifiedSyncPullResponse(
            entries=[
                DayEntrySchema.model_validate(r)
                for r in (await db.execute(entries_stmt)).scalars().all()
            ],
            categories=[
                CategorySchema.model_validate(r)
                for r in (await db.execute(cats_stmt)).scalars().all()
            ],
            custom_tags=[
                CustomTagSchema.model_validate(r)
                for r in (await db.execute(tags_stmt)).scalars().all()
            ],
            custom_palettes=[
                CustomPaletteSchema.model_validate(r)
                for r in (await db.execute(pals_stmt)).scalars().all()
            ],
            reminders=[
                ReminderSchema.model_validate(r)
                for r in (await db.execute(rems_stmt)).scalars().all()
            ],
            settings=(
                UserSettingsSchema.model_validate(settings_row)
                if settings_row is not None
                else None
            ),
            total_server_entries=total_server_entries,
            server_timestamp=current_time,
        )

    @staticmethod
    async def check_status(
        db: AsyncSession,
        user_id: str,
        since: int = 0,
    ) -> SyncStatusResponse:
        total_entries_stmt = (
            select(func.count())
            .select_from(DayEntryModel)
            .where(DayEntryModel.user_id == user_id, DayEntryModel.is_deleted.is_(False))
        )
        total_server_entries = int((await db.execute(total_entries_stmt)).scalar_one() or 0)

        # Query max synced_at across all user entities
        max_entry = (
            await db.execute(
                select(func.max(DayEntryModel.synced_at)).where(DayEntryModel.user_id == user_id)
            )
        ).scalar_one_or_none() or 0
        max_cat = (
            await db.execute(
                select(func.max(CategoryModel.synced_at)).where(CategoryModel.user_id == user_id)
            )
        ).scalar_one_or_none() or 0
        max_tag = (
            await db.execute(
                select(func.max(CustomTagModel.synced_at)).where(CustomTagModel.user_id == user_id)
            )
        ).scalar_one_or_none() or 0
        max_pal = (
            await db.execute(
                select(func.max(CustomPaletteModel.synced_at)).where(
                    CustomPaletteModel.user_id == user_id
                )
            )
        ).scalar_one_or_none() or 0
        max_rem = (
            await db.execute(
                select(func.max(ReminderModel.synced_at)).where(ReminderModel.user_id == user_id)
            )
        ).scalar_one_or_none() or 0
        max_settings = (
            await db.execute(
                select(func.max(UserSettings.synced_at)).where(UserSettings.user_id == user_id)
            )
        ).scalar_one_or_none() or 0

        latest_server_timestamp = max(
            int(max_entry),
            int(max_cat),
            int(max_tag),
            int(max_pal),
            int(max_rem),
            int(max_settings),
        )

        has_changes = latest_server_timestamp > since

        return SyncStatusResponse(
            has_changes=has_changes,
            latest_server_timestamp=latest_server_timestamp,
            total_server_entries=total_server_entries,
        )

    @staticmethod
    async def _upsert_simple(
        db: AsyncSession,
        user_id: str,
        model: type[CategoryModel] | type[CustomPaletteModel] | type[ReminderModel],
        items: list[CategorySchema] | list[CustomPaletteSchema] | list[ReminderSchema],
        fields: tuple[str, ...],
        stamp: int,
    ) -> list[str]:
        """LWW upsert for entities identified only by (id, user_id)."""
        synced_ids: list[str] = []
        for item in items:
            existing = await db.get(model, (item.id, user_id))
            if existing is None:
                row = model(id=item.id, user_id=user_id, synced_at=stamp)
                for field in fields:
                    setattr(row, field, getattr(item, field))
                db.add(row)
            else:
                _apply_lww(existing, item, fields, stamp)
            synced_ids.append(item.id)
        await db.flush()
        return synced_ids

    @staticmethod
    async def _upsert_entries(
        db: AsyncSession,
        user_id: str,
        items: list[DayEntrySchema],
        stamp: int,
        vault_enabled: bool | None = None,
    ) -> list[str]:
        """LWW upsert for day entries, deduplicated by calendar date.

        Two devices logging the same day offline generate different entry IDs. The
        server keeps a single row per (user, date); clients adopt the server's ID for
        that date on their next pull (they match incoming rows by id OR date).

        E2EE policy: while the user's vault is enabled, incoming rows that claim to
        be plaintext are silently dropped (never stored, never cached). Legacy
        clients pushing plaintext receive an accepted response so their sync cursor
        marks the batch delivered, but the encrypted server rows stay untouched.
        This is what makes journal encryption server-side-sticky.
        """
        if vault_enabled is None:
            vault_enabled = await E2eeService.is_enabled(db, user_id)

        synced_ids: list[str] = []
        for item in items:
            if vault_enabled and not item.is_encrypted:
                synced_ids.append(item.id)
                continue
            existing = await db.get(DayEntryModel, (item.id, user_id))
            if existing is None:
                by_date = select(DayEntryModel).where(
                    DayEntryModel.user_id == user_id, DayEntryModel.date == item.date
                )
                existing = (await db.execute(by_date)).scalar_one_or_none()

            if existing is None:
                row = DayEntryModel(
                    id=item.id,
                    user_id=user_id,
                    created_at=item.created_at,
                    synced_at=stamp,
                )
                for field in ENTRY_FIELDS:
                    setattr(row, field, getattr(item, field))
                db.add(row)
                # Flush so a later item in this batch with the same date sees this row
                await db.flush()
            else:
                _apply_lww(existing, item, ENTRY_FIELDS, stamp)
            synced_ids.append(item.id)
        await db.flush()
        return synced_ids

    @staticmethod
    async def _upsert_tags(
        db: AsyncSession,
        user_id: str,
        items: list[CustomTagSchema],
        stamp: int,
    ) -> list[str]:
        """LWW upsert for custom tags, deduplicated by (category_id, case-insensitive name)."""
        synced_ids: list[str] = []
        for item in items:
            existing = await db.get(CustomTagModel, (item.id, user_id))
            if existing is None:
                by_name = select(CustomTagModel).where(
                    CustomTagModel.user_id == user_id,
                    CustomTagModel.category_id == item.category_id,
                    func.lower(func.trim(CustomTagModel.name)) == item.name.strip().lower(),
                )
                existing = (await db.execute(by_name)).scalars().first()

            if existing is None:
                if item.is_deleted:
                    synced_ids.append(item.id)
                    continue
                row = CustomTagModel(
                    id=item.id,
                    user_id=user_id,
                    created_at=item.created_at,
                    synced_at=stamp,
                )
                for field in TAG_FIELDS:
                    setattr(row, field, getattr(item, field))
                db.add(row)
                await db.flush()
            else:
                # If existing was matched ONLY by name (different ID) and item is deleted:
                # Do NOT delete existing! item was a client duplicate with a different ID.
                if existing.id != item.id and item.is_deleted:
                    synced_ids.append(item.id)
                    continue
                _apply_lww(existing, item, TAG_FIELDS, stamp)
            synced_ids.append(item.id)
        await db.flush()
        return synced_ids

    @staticmethod
    async def _upsert_settings(
        db: AsyncSession,
        user_id: str,
        incoming: UserSettingsSchema,
        stamp: int,
    ) -> bool:
        existing = await db.get(UserSettings, user_id)
        if existing is None:
            row = UserSettings(user_id=user_id, synced_at=stamp)
            for field in SETTINGS_FIELDS:
                setattr(row, field, getattr(incoming, field))
            db.add(row)
            return True
        accepted = incoming.updated_at >= existing.updated_at
        _apply_lww(existing, incoming, SETTINGS_FIELDS, stamp)
        return accepted
