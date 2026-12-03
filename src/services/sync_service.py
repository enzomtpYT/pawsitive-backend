from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import and_, func, or_, select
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

# Clamp future client timestamps to at most +5 minutes ahead of server time to prevent LWW poisoning
MAX_CLOCK_SKEW_MS = 300_000


def _clamp_client_timestamp(ts_ms: int, server_now_ms: int) -> int:
    max_allowed = server_now_ms + MAX_CLOCK_SKEW_MS
    return max_allowed if ts_ms > max_allowed else ts_ms


def _parse_pull_cursor(cursor: str) -> tuple[int, str]:
    try:
        ts_part, item_id = cursor.split(":", 1)
        ts_val = int(ts_part)
        if not item_id:
            raise ValueError("Empty cursor id")
        return ts_val, item_id
    except ValueError as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed pagination cursor",
        ) from err


ENTRY_FIELDS = (
    "date",
    "score",
    "scores",
    "score_timestamps",
    "palette_id",
    "notes",
    "tags",
    "emotions",
    "habits",
    "images",
    "audio_notes",
    "health_metrics",
    "updated_at",
    "is_deleted",
    "is_encrypted",
    "payload",
)
CATEGORY_FIELDS = (
    "name",
    "type",
    "unit",
    "goal_value",
    "goal_period",
    "sort_order",
    "updated_at",
    "is_deleted",
)
TAG_FIELDS = ("category_id", "name", "updated_at", "is_deleted")
PALETTE_FIELDS = ("name", "colors", "is_custom", "updated_at", "is_deleted")
REMINDER_FIELDS = (
    "hour",
    "minute",
    "message",
    "is_enabled",
    "days",
    "skip_if_logged",
    "updated_at",
    "is_deleted",
)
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

    - Incoming timestamp is clamped to server time + MAX_CLOCK_SKEW_MS.
    - Incoming newer: copy its fields onto the stored row.
    - Stored equal: copy only if values changed.
    - Stored newer: keep the stored row.
    """
    effective_updated_at = _clamp_client_timestamp(int(incoming.updated_at), stamp)
    if effective_updated_at > existing.updated_at:
        for field in fields:
            val = effective_updated_at if field == "updated_at" else getattr(incoming, field)
            setattr(existing, field, val)
        existing.synced_at = stamp
        return True
    elif effective_updated_at == existing.updated_at:
        changed = False
        for field in fields:
            val = effective_updated_at if field == "updated_at" else getattr(incoming, field)
            if getattr(existing, field) != val:
                setattr(existing, field, val)
                changed = True
        if changed:
            existing.synced_at = stamp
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
        synced_ids, rejected_ids = await SyncService._upsert_entries(
            db, user_id, payload.entries, now_ms()
        )
        await db.commit()
        return EntryPushResponse(
            status="ok",
            synced_ids=synced_ids,
            rejected_ids=rejected_ids,
            server_timestamp=now_ms(),
        )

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
        synced_entry_ids, rejected_entry_ids = await SyncService._upsert_entries(
            db, user_id, payload.entries, stamp
        )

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
            rejected_entry_ids=rejected_entry_ids,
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
        cursor: str | None = None,
        limit: int | None = None,
    ) -> UnifiedSyncPullResponse:
        current_time = now_ms()
        effective_since = max(0, since - SYNC_OVERLAP_MS) if since > 0 else 0

        entries_stmt = select(DayEntryModel).where(
            DayEntryModel.user_id == user_id, DayEntryModel.synced_at > effective_since
        )
        if cursor is not None:
            cursor_ts, cursor_id = _parse_pull_cursor(cursor)
            entries_stmt = entries_stmt.where(
                or_(
                    DayEntryModel.synced_at > cursor_ts,
                    and_(DayEntryModel.synced_at == cursor_ts, DayEntryModel.id > cursor_id),
                )
            )
        if limit is not None:
            entries_stmt = entries_stmt.order_by(
                DayEntryModel.synced_at.asc(), DayEntryModel.id.asc()
            ).limit(limit + 1)
        else:
            entries_stmt = entries_stmt.order_by(DayEntryModel.date.asc())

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
        entry_rows = list((await db.execute(entries_stmt)).scalars().all())
        has_more = False
        next_cursor: str | None = None
        if limit is not None and len(entry_rows) > limit:
            has_more = True
            entry_rows = entry_rows[:limit]
            last_row = entry_rows[-1]
            next_cursor = f"{last_row.synced_at}:{last_row.id}"

        cat_rows = (await db.execute(cats_stmt)).scalars().all()
        tag_rows = (await db.execute(tags_stmt)).scalars().all()
        pal_rows = (await db.execute(pals_stmt)).scalars().all()
        rem_rows = (await db.execute(rems_stmt)).scalars().all()
        settings_row = (await db.execute(settings_stmt)).scalar_one_or_none()

        if effective_since == 0 and limit is None and cursor is None:
            total_server_entries = sum(1 for r in entry_rows if not r.is_deleted)
        else:
            total_entries_stmt = (
                select(func.count())
                .select_from(DayEntryModel)
                .where(DayEntryModel.user_id == user_id, DayEntryModel.is_deleted.is_(False))
            )
            total_server_entries = int((await db.execute(total_entries_stmt)).scalar_one() or 0)

        return UnifiedSyncPullResponse(
            entries=[DayEntrySchema.model_validate(r) for r in entry_rows],
            categories=[CategorySchema.model_validate(r) for r in cat_rows],
            custom_tags=[CustomTagSchema.model_validate(r) for r in tag_rows],
            custom_palettes=[CustomPaletteSchema.model_validate(r) for r in pal_rows],
            reminders=[ReminderSchema.model_validate(r) for r in rem_rows],
            settings=(
                UserSettingsSchema.model_validate(settings_row)
                if settings_row is not None
                else None
            ),
            total_server_entries=total_server_entries,
            next_cursor=next_cursor,
            has_more=has_more,
            server_timestamp=current_time,
        )

    @staticmethod
    async def check_status(
        db: AsyncSession,
        user_id: str,
        since: int = 0,
    ) -> SyncStatusResponse:
        # Collapse 7 sequential queries (1 COUNT + 6 MAX) into a single DB round-trip
        status_stmt = select(
            select(func.count())
            .select_from(DayEntryModel)
            .where(DayEntryModel.user_id == user_id, DayEntryModel.is_deleted.is_(False))
            .scalar_subquery()
            .label("total_entries"),
            select(func.max(DayEntryModel.synced_at))
            .where(DayEntryModel.user_id == user_id)
            .scalar_subquery()
            .label("max_entry"),
            select(func.max(CategoryModel.synced_at))
            .where(CategoryModel.user_id == user_id)
            .scalar_subquery()
            .label("max_cat"),
            select(func.max(CustomTagModel.synced_at))
            .where(CustomTagModel.user_id == user_id)
            .scalar_subquery()
            .label("max_tag"),
            select(func.max(CustomPaletteModel.synced_at))
            .where(CustomPaletteModel.user_id == user_id)
            .scalar_subquery()
            .label("max_pal"),
            select(func.max(ReminderModel.synced_at))
            .where(ReminderModel.user_id == user_id)
            .scalar_subquery()
            .label("max_rem"),
            select(func.max(UserSettings.synced_at))
            .where(UserSettings.user_id == user_id)
            .scalar_subquery()
            .label("max_settings"),
        )
        row = (await db.execute(status_stmt)).one()

        total_server_entries = int(row.total_entries or 0)
        latest_server_timestamp = max(
            int(row.max_entry or 0),
            int(row.max_cat or 0),
            int(row.max_tag or 0),
            int(row.max_pal or 0),
            int(row.max_rem or 0),
            int(row.max_settings or 0),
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
        """Batch-prefetched LWW upsert for entities identified only by (id, user_id)."""
        if not items:
            return []
        incoming_ids = [item.id for item in items]
        existing_rows = (
            (
                await db.execute(
                    select(model).where(model.user_id == user_id, model.id.in_(incoming_ids))
                )
            )
            .scalars()
            .all()
        )
        by_id: dict[str, Any] = {r.id: r for r in existing_rows}

        synced_ids: list[str] = []
        for item in items:
            existing = by_id.get(item.id)
            if existing is None:
                row = model(id=item.id, user_id=user_id, synced_at=stamp)
                for field in fields:
                    val = (
                        _clamp_client_timestamp(int(getattr(item, field)), stamp)
                        if field == "updated_at"
                        else getattr(item, field)
                    )
                    setattr(row, field, val)
                db.add(row)
                by_id[item.id] = row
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
    ) -> tuple[list[str], list[str]]:
        """Batch-prefetched LWW upsert for day entries, deduplicated by calendar date."""
        if not items:
            return [], []
        if vault_enabled is None:
            vault_enabled = await E2eeService.is_enabled(db, user_id)

        eligible_items = [item for item in items if not (vault_enabled and not item.is_encrypted)]
        by_id: dict[str, DayEntryModel] = {}
        by_date: dict[str, DayEntryModel] = {}
        if eligible_items:
            incoming_ids = [item.id for item in eligible_items]
            incoming_dates = [item.date for item in eligible_items]
            existing_rows = (
                (
                    await db.execute(
                        select(DayEntryModel).where(
                            DayEntryModel.user_id == user_id,
                            or_(
                                DayEntryModel.id.in_(incoming_ids),
                                DayEntryModel.date.in_(incoming_dates),
                            ),
                        )
                    )
                )
                .scalars()
                .all()
            )
            for r in existing_rows:
                by_id[r.id] = r
                by_date[r.date] = r

        synced_ids: list[str] = []
        rejected_ids: list[str] = []
        for item in items:
            if vault_enabled and not item.is_encrypted:
                rejected_ids.append(item.id)
                continue
            existing_by_id = by_id.get(item.id)
            existing_by_date = by_date.get(item.date)

            # Handle date-mutation conflict cleanly instead of triggering IntegrityError (500)
            if (
                existing_by_id is not None
                and existing_by_date is not None
                and existing_by_id.id != existing_by_date.id
            ):
                if not existing_by_date.is_deleted:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=(
                            f"Date conflict: entry '{existing_by_date.id}' already occupies "
                            f"date '{item.date}'"
                        ),
                    )
                # Target date row is a soft-deleted tombstone -> merge incoming onto it
                _apply_lww(existing_by_date, item, ENTRY_FIELDS, stamp)
                synced_ids.append(item.id)
                continue

            existing = existing_by_id or existing_by_date
            if existing is None:
                row = DayEntryModel(
                    id=item.id,
                    user_id=user_id,
                    created_at=item.created_at,
                    synced_at=stamp,
                )
                for field in ENTRY_FIELDS:
                    val = (
                        _clamp_client_timestamp(int(getattr(item, field)), stamp)
                        if field == "updated_at"
                        else getattr(item, field)
                    )
                    setattr(row, field, val)
                db.add(row)
                by_id[row.id] = row
                by_date[row.date] = row
            else:
                old_date = existing.date
                _apply_lww(existing, item, ENTRY_FIELDS, stamp)
                if existing.date != old_date:
                    by_date.pop(old_date, None)
                    by_date[existing.date] = existing
            synced_ids.append(item.id)
        await db.flush()
        return synced_ids, rejected_ids

    @staticmethod
    async def _upsert_tags(
        db: AsyncSession,
        user_id: str,
        items: list[CustomTagSchema],
        stamp: int,
    ) -> list[str]:
        """Batch-prefetched LWW upsert for custom tags (scoped to incoming IDs & categories)."""
        if not items:
            return []
        incoming_ids = [item.id for item in items]
        incoming_cats = list({item.category_id for item in items})
        existing_rows = (
            (
                await db.execute(
                    select(CustomTagModel).where(
                        CustomTagModel.user_id == user_id,
                        or_(
                            CustomTagModel.id.in_(incoming_ids),
                            CustomTagModel.category_id.in_(incoming_cats),
                        ),
                    )
                )
            )
            .scalars()
            .all()
        )
        by_id: dict[str, CustomTagModel] = {}
        by_cat_name: dict[tuple[str, str], CustomTagModel] = {}
        for r in existing_rows:
            by_id[r.id] = r
            by_cat_name[(r.category_id, r.name.strip().lower())] = r

        synced_ids: list[str] = []
        for item in items:
            norm_key = (item.category_id, item.name.strip().lower())
            existing = by_id.get(item.id) or by_cat_name.get(norm_key)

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
                    val = (
                        _clamp_client_timestamp(int(getattr(item, field)), stamp)
                        if field == "updated_at"
                        else getattr(item, field)
                    )
                    setattr(row, field, val)
                db.add(row)
                by_id[row.id] = row
                by_cat_name[norm_key] = row
            else:
                if existing.id != item.id and item.is_deleted:
                    synced_ids.append(item.id)
                    continue
                old_key = (existing.category_id, existing.name.strip().lower())
                _apply_lww(existing, item, TAG_FIELDS, stamp)
                new_key = (existing.category_id, existing.name.strip().lower())
                if new_key != old_key:
                    by_cat_name.pop(old_key, None)
                    by_cat_name[new_key] = existing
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
        clamped_updated = _clamp_client_timestamp(int(incoming.updated_at), stamp)
        if existing is None:
            row = UserSettings(user_id=user_id, synced_at=stamp)
            for field in SETTINGS_FIELDS:
                val = clamped_updated if field == "updated_at" else getattr(incoming, field)
                setattr(row, field, val)
            db.add(row)
            return True
        accepted = clamped_updated >= existing.updated_at
        _apply_lww(existing, incoming, SETTINGS_FIELDS, stamp)
        return accepted

    @staticmethod
    async def get_user_settings(db: AsyncSession, user_id: str) -> UserSettingsSchema:
        row = await db.get(UserSettings, user_id)
        if row is None:
            return UserSettingsSchema()
        return UserSettingsSchema.model_validate(row)

    @staticmethod
    async def list_custom_palettes(db: AsyncSession, user_id: str) -> list[CustomPaletteSchema]:
        stmt = select(CustomPaletteModel).where(
            CustomPaletteModel.user_id == user_id,
            CustomPaletteModel.is_deleted.is_(False),
        )
        rows = (await db.execute(stmt)).scalars().all()
        return [CustomPaletteSchema.model_validate(r) for r in rows]

    @staticmethod
    async def list_categories(db: AsyncSession, user_id: str) -> list[CategorySchema]:
        stmt = (
            select(CategoryModel)
            .where(CategoryModel.user_id == user_id, CategoryModel.is_deleted.is_(False))
            .order_by(CategoryModel.sort_order.asc())
        )
        rows = (await db.execute(stmt)).scalars().all()
        return [CategorySchema.model_validate(r) for r in rows]

    @staticmethod
    async def list_custom_tags(db: AsyncSession, user_id: str) -> list[CustomTagSchema]:
        stmt = select(CustomTagModel).where(
            CustomTagModel.user_id == user_id,
            CustomTagModel.is_deleted.is_(False),
        )
        rows = (await db.execute(stmt)).scalars().all()
        return [CustomTagSchema.model_validate(r) for r in rows]

    @staticmethod
    async def list_reminders(db: AsyncSession, user_id: str) -> list[ReminderSchema]:
        stmt = select(ReminderModel).where(
            ReminderModel.user_id == user_id,
            ReminderModel.is_deleted.is_(False),
        )
        rows = (await db.execute(stmt)).scalars().all()
        return [ReminderSchema.model_validate(r) for r in rows]
