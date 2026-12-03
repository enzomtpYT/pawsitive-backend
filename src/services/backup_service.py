import json
import re
import uuid
from collections.abc import AsyncGenerator
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.security import now_ms
from src.models.e2ee import E2eeSlotModel
from src.models.entry import DayEntryModel, EntryAudioModel, EntryPhotoModel
from src.models.heart_rate import TelemetryWidgetModel
from src.models.taxonomy import (
    CategoryModel,
    CustomPaletteModel,
    CustomTagModel,
    ReminderModel,
)
from src.models.user import UserSettings
from src.schemas.backup import BackupImportSummary, BackupV2Payload
from src.schemas.e2ee import E2eeSlotSchema
from src.schemas.entry import DayEntrySchema, EntryAudioSchema, EntryPhotoSchema
from src.schemas.heart_rate import WidgetEntitySchema
from src.schemas.sync import UnifiedSyncPushRequest
from src.schemas.taxonomy import (
    CategorySchema,
    CustomPaletteSchema,
    CustomTagSchema,
    ReminderSchema,
    UserSettingsSchema,
)
from src.services.sync_service import SyncService

UUID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def is_uuid(val: str) -> bool:
    return bool(UUID_PATTERN.match(val.strip()))


def normalize_to_iso_date(raw_date: str) -> str:
    parts = raw_date.strip().split("-")
    if len(parts) != 3:
        return raw_date.strip()
    try:
        y = int(parts[0])
        m = int(parts[1])
        d = int(parts[2])
        return f"{y:04d}-{m:02d}-{d:02d}"
    except ValueError:
        return raw_date.strip()


def format_export_date(iso_date: str) -> str:
    parts = iso_date.strip().split("-")
    if len(parts) != 3:
        return iso_date.strip()
    try:
        y = parts[0]
        m = str(int(parts[1]))
        d = str(int(parts[2]))
        return f"{y}-{m}-{d}"
    except ValueError:
        return iso_date.strip()


class BackupService:
    @staticmethod
    async def export_v2_backup(db: AsyncSession, user_id: str) -> BackupV2Payload:
        settings_row = await db.get(UserSettings, user_id)
        settings_schema = (
            UserSettingsSchema.model_validate(settings_row)
            if settings_row is not None
            else UserSettingsSchema()
        )

        pals_stmt = select(CustomPaletteModel).where(
            CustomPaletteModel.user_id == user_id,
            CustomPaletteModel.is_deleted.is_(False),
        )
        cats_stmt = (
            select(CategoryModel)
            .where(CategoryModel.user_id == user_id, CategoryModel.is_deleted.is_(False))
            .order_by(CategoryModel.sort_order.asc())
        )
        tags_stmt = select(CustomTagModel).where(
            CustomTagModel.user_id == user_id,
            CustomTagModel.is_deleted.is_(False),
        )
        rems_stmt = select(ReminderModel).where(
            ReminderModel.user_id == user_id,
            ReminderModel.is_deleted.is_(False),
        )
        entries_stmt = (
            select(DayEntryModel)
            .where(DayEntryModel.user_id == user_id, DayEntryModel.is_deleted.is_(False))
            .order_by(DayEntryModel.date.asc())
        )
        photos_stmt = select(EntryPhotoModel).where(
            EntryPhotoModel.user_id == user_id,
            EntryPhotoModel.is_deleted.is_(False),
        )

        palettes = [
            CustomPaletteSchema.model_validate(r)
            for r in (await db.execute(pals_stmt)).scalars().all()
        ]
        categories = [
            CategorySchema.model_validate(r) for r in (await db.execute(cats_stmt)).scalars().all()
        ]
        custom_tags = [
            CustomTagSchema.model_validate(r) for r in (await db.execute(tags_stmt)).scalars().all()
        ]
        reminders = [
            ReminderSchema.model_validate(r) for r in (await db.execute(rems_stmt)).scalars().all()
        ]
        entries = [
            DayEntrySchema.model_validate(r)
            for r in (await db.execute(entries_stmt)).scalars().all()
        ]
        photos = [
            EntryPhotoSchema(
                id=p.id,
                user_id=p.user_id,
                entry_id=p.entry_id,
                sha256=p.sha256,
                storage_backend=p.storage_backend,
                original_filename=p.original_filename,
                mime_type=p.mime_type,
                size_bytes=p.size_bytes,
                created_at=p.created_at,
                is_deleted=p.is_deleted,
                download_url=f"/api/v1/media/photos/{p.id}",
            )
            for p in (await db.execute(photos_stmt)).scalars().all()
        ]
        audio_stmt = select(EntryAudioModel).where(
            EntryAudioModel.user_id == user_id,
            EntryAudioModel.is_deleted.is_(False),
        )
        audio = [
            EntryAudioSchema(
                id=a.id,
                user_id=a.user_id,
                entry_id=a.entry_id,
                sha256=a.sha256,
                storage_backend=a.storage_backend,
                original_filename=a.original_filename,
                mime_type=a.mime_type,
                size_bytes=a.size_bytes,
                duration_ms=a.duration_ms,
                created_at=a.created_at,
                is_deleted=a.is_deleted,
                download_url=f"/api/v1/media/audio/{a.id}",
            )
            for a in (await db.execute(audio_stmt)).scalars().all()
        ]
        slots_stmt = (
            select(E2eeSlotModel)
            .where(E2eeSlotModel.user_id == user_id)
            .order_by(E2eeSlotModel.slot.asc())
        )
        e2ee_slots = [
            E2eeSlotSchema.model_validate(s) for s in (await db.execute(slots_stmt)).scalars().all()
        ]
        widgets_stmt = (
            select(TelemetryWidgetModel)
            .where(TelemetryWidgetModel.user_id == user_id)
            .order_by(TelemetryWidgetModel.created_at.asc())
        )
        telemetry_widgets = [
            WidgetEntitySchema.model_validate(w)
            for w in (await db.execute(widgets_stmt)).scalars().all()
        ]

        return BackupV2Payload(
            version=2,
            exported_at=now_ms(),
            settings=settings_schema,
            custom_palettes=palettes,
            categories=categories,
            custom_tags=custom_tags,
            reminders=reminders,
            entries=entries,
            photos=photos,
            audio=audio,
            e2ee_slots=e2ee_slots,
            telemetry_widgets=telemetry_widgets,
        )

    @staticmethod
    async def stream_v2_backup_json(db: AsyncSession, user_id: str) -> AsyncGenerator[bytes, None]:
        """Yield a V2 backup JSON document in chunks to avoid duplicating huge strings in memory."""
        payload = await BackupService.export_v2_backup(db=db, user_id=user_id)
        data = payload.model_dump(mode="json")
        header_parts = [
            f'"version":{json.dumps(data["version"])}',
            f'"exported_at":{json.dumps(data["exported_at"])}',
            f'"settings":{json.dumps(data["settings"])}',
            f'"custom_palettes":{json.dumps(data["custom_palettes"])}',
            f'"categories":{json.dumps(data["categories"])}',
            f'"custom_tags":{json.dumps(data["custom_tags"])}',
            f'"reminders":{json.dumps(data["reminders"])}',
            f'"photos":{json.dumps(data["photos"])}',
            f'"audio":{json.dumps(data["audio"])}',
            f'"e2ee_slots":{json.dumps(data["e2ee_slots"])}',
            f'"telemetry_widgets":{json.dumps(data["telemetry_widgets"])}',
        ]
        yield ("{" + ",".join(header_parts) + ',"entries":[').encode("utf-8")
        for idx, entry in enumerate(data["entries"]):
            prefix = "," if idx > 0 else ""
            yield (prefix + json.dumps(entry)).encode("utf-8")
        yield b"]}"

    @staticmethod
    async def stream_legacy_backup_json(
        db: AsyncSession, user_id: str
    ) -> AsyncGenerator[bytes, None]:
        items = await BackupService.export_legacy_pawsitive_array(db=db, user_id=user_id)
        yield b"["
        for idx, item in enumerate(items):
            prefix = "," if idx > 0 else ""
            yield (prefix + json.dumps(item)).encode("utf-8")
        yield b"]"

    @staticmethod
    async def export_legacy_pawsitive_array(db: AsyncSession, user_id: str) -> list[dict[str, Any]]:
        """Produces a JSON array identical to Pawsitive mobile's BackupService.exportToJson."""
        cats_stmt = select(CategoryModel).where(
            CategoryModel.user_id == user_id, CategoryModel.is_deleted.is_(False)
        )
        entries_stmt = (
            select(DayEntryModel)
            .where(DayEntryModel.user_id == user_id, DayEntryModel.is_deleted.is_(False))
            .order_by(DayEntryModel.date.asc())
        )
        categories = (await db.execute(cats_stmt)).scalars().all()
        cat_id_to_name = {c.id: c.name for c in categories}

        entries = (await db.execute(entries_stmt)).scalars().all()
        export_list: list[dict[str, Any]] = []

        for entry in entries:
            tags_list: list[dict[str, Any]] = []
            if entry.tags:
                tags_list.append({"type": "Activities", "entries": entry.tags})
            if entry.emotions:
                tags_list.append({"type": "Emotions", "entries": entry.emotions})

            if entry.is_encrypted:
                # E2EE entries cannot be represented in the legacy plaintext export;
                # ship their ciphertext blob through so an E2EE-aware client can
                # decrypt it on restore, and mark them clearly.
                export_list.append(
                    {
                        "date": format_export_date(entry.date),
                        "type": "MOOD",
                        "is_encrypted": True,
                        "payload": entry.payload or "",
                    }
                )
                continue

            export_habits: dict[str, float] = {}
            for k, val in (entry.habits or {}).items():
                resolved_name = cat_id_to_name.get(k.strip(), k.strip())
                if is_uuid(resolved_name):
                    continue
                export_habits[resolved_name] = float(val)

            item: dict[str, Any] = {
                "date": format_export_date(entry.date),
                "type": "MOOD",
                "scores": entry.scores if entry.scores else [entry.score],
                "notes": entry.notes or "",
                "tags": tags_list,
            }
            if export_habits:
                item["habits"] = export_habits
            if entry.images:
                item["images"] = entry.images
            export_list.append(item)

        return export_list

    @staticmethod
    async def import_backup_data(
        db: AsyncSession,
        user_id: str,
        raw_data: dict[str, Any] | list[Any],
    ) -> BackupImportSummary:
        if isinstance(raw_data, dict):
            payload = BackupV2Payload.model_validate(raw_data)
            push_req = UnifiedSyncPushRequest(
                entries=payload.entries,
                categories=payload.categories,
                custom_tags=payload.custom_tags,
                custom_palettes=payload.custom_palettes,
                reminders=payload.reminders,
                settings=payload.settings,
            )
            res = await SyncService.push_unified(db, user_id, push_req)
            return BackupImportSummary(
                status="ok",
                detected_format="v2_envelope",
                imported_entries=len(res.synced_entry_ids),
                imported_categories=len(res.synced_category_ids),
                imported_custom_tags=len(res.synced_tag_ids),
                imported_custom_palettes=len(res.synced_palette_ids),
                imported_reminders=len(res.synced_reminder_ids),
                settings_updated=res.settings_synced,
                server_timestamp=res.server_timestamp,
            )

        if isinstance(raw_data, list):
            return await BackupService._import_legacy_pawsitive_array(db, user_id, raw_data)

        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid backup payload: expected v2 JSON object or Pawsitive JSON array",
        )

    @staticmethod
    async def _import_legacy_pawsitive_array(
        db: AsyncSession,
        user_id: str,
        raw_list: list[Any],
    ) -> BackupImportSummary:
        now = now_ms()

        existing_cats_stmt = select(CategoryModel).where(CategoryModel.user_id == user_id)
        existing_cats = (await db.execute(existing_cats_stmt)).scalars().all()
        cat_by_lower: dict[str, CategorySchema] = {
            c.name.strip().lower(): CategorySchema.model_validate(c) for c in existing_cats
        }
        cat_by_id: dict[str, CategorySchema] = {
            c.id: CategorySchema.model_validate(c) for c in existing_cats
        }

        existing_tags_stmt = select(CustomTagModel).where(CustomTagModel.user_id == user_id)
        existing_tags = (await db.execute(existing_tags_stmt)).scalars().all()
        known_tags: set[tuple[str, str]] = {
            (t.category_id, t.name.strip().lower()) for t in existing_tags
        }

        existing_entries_stmt = select(DayEntryModel).where(DayEntryModel.user_id == user_id)
        existing_entries_by_date: dict[str, DayEntryModel] = {
            e.date: e for e in (await db.execute(existing_entries_stmt)).scalars().all()
        }

        new_categories: list[CategorySchema] = []
        new_custom_tags: list[CustomTagSchema] = []
        entries_to_upsert: list[DayEntrySchema] = []

        for item in raw_list:
            if not isinstance(item, dict):
                continue

            raw_date = str(item.get("date", "")).strip()
            if not raw_date:
                continue
            iso_date = normalize_to_iso_date(raw_date)

            # E2EE-aware legacy exports carry opaque ciphertext payloads; re-ship them
            # verbatim (reusing existing entry ID for this date so IDs never churn).
            if item.get("is_encrypted") is True:
                payload_val = item.get("payload")
                if isinstance(payload_val, str) and payload_val:
                    existing_entry = existing_entries_by_date.get(iso_date)
                    entries_to_upsert.append(
                        DayEntrySchema(
                            id=existing_entry.id if existing_entry else str(uuid.uuid4()),
                            user_id=user_id,
                            date=iso_date,
                            is_encrypted=True,
                            payload=payload_val,
                            created_at=existing_entry.created_at if existing_entry else now,
                            updated_at=now,
                            is_deleted=False,
                        )
                    )
                continue

            raw_scores = item.get("scores")
            scores: list[int] = []
            if isinstance(raw_scores, list):
                for s in raw_scores:
                    try:
                        val = int(s)
                        if 1 <= val <= 5:
                            scores.append(val)
                    except (ValueError, TypeError):
                        pass
            if not scores:
                scores = [3]

            notes_val = item.get("notes")
            notes = str(notes_val) if notes_val is not None else None
            tags: list[str] = []
            emotions: list[str] = []

            raw_tags = item.get("tags")
            if isinstance(raw_tags, list):
                for tag_obj in raw_tags:
                    if not isinstance(tag_obj, dict):
                        continue
                    cat_type_name = str(tag_obj.get("type") or "Activities").strip() or "Activities"
                    cat_lower = cat_type_name.lower()
                    raw_tag_entries = tag_obj.get("entries")
                    tag_names = (
                        [str(e).strip() for e in raw_tag_entries if str(e).strip()]
                        if isinstance(raw_tag_entries, list)
                        else []
                    )

                    cat = cat_by_lower.get(cat_lower)
                    if cat is None:
                        cat_id = (
                            "cat_emotions"
                            if cat_lower == "emotions"
                            else (
                                "cat_activities" if cat_lower == "activities" else str(uuid.uuid4())
                            )
                        )
                        cat = CategorySchema(
                            id=cat_id,
                            name=cat_type_name,
                            type="tags",
                            sort_order=len(cat_by_lower),
                            updated_at=now,
                        )
                        cat_by_lower[cat_lower] = cat
                        cat_by_id[cat.id] = cat
                        new_categories.append(cat)

                    for t_name in tag_names:
                        key = (cat.id, t_name.lower())
                        if key not in known_tags:
                            known_tags.add(key)
                            new_custom_tags.append(
                                CustomTagSchema(
                                    id=str(uuid.uuid4()),
                                    category_id=cat.id,
                                    name=t_name,
                                    created_at=now,
                                    updated_at=now,
                                )
                            )

                    if cat_lower == "emotions":
                        emotions.extend(tag_names)
                    else:
                        tags.extend(tag_names)

            habits_map: dict[str, float] = {}
            raw_habits = item.get("habits")
            if isinstance(raw_habits, dict):
                for h_key_raw, h_val_raw in raw_habits.items():
                    h_key = str(h_key_raw).strip()
                    if not h_key:
                        continue
                    try:
                        h_val = float(h_val_raw)
                    except (ValueError, TypeError):
                        h_val = 0.0

                    if h_key in cat_by_id:
                        resolved_habit_name = cat_by_id[h_key].name
                    elif is_uuid(h_key):
                        continue
                    else:
                        resolved_habit_name = h_key

                    habits_map[resolved_habit_name] = h_val
                    habit_lower = resolved_habit_name.lower()
                    if habit_lower not in cat_by_lower:
                        formatted_name = (
                            resolved_habit_name[0].upper() + resolved_habit_name[1:]
                            if len(resolved_habit_name) > 1
                            else resolved_habit_name.upper()
                        )
                        unit = "min" if ("min" in habit_lower or "time" in habit_lower) else "count"
                        habit_cat = CategorySchema(
                            id=str(uuid.uuid4()),
                            name=formatted_name,
                            type="counter",
                            unit=unit,
                            sort_order=len(cat_by_lower),
                            updated_at=now,
                        )
                        cat_by_lower[habit_lower] = habit_cat
                        cat_by_id[habit_cat.id] = habit_cat
                        new_categories.append(habit_cat)

            raw_images = item.get("images")
            images = [str(img) for img in raw_images] if isinstance(raw_images, list) else []

            existing_entry = existing_entries_by_date.get(iso_date)
            entry_schema = DayEntrySchema(
                id=existing_entry.id if existing_entry else str(uuid.uuid4()),
                user_id=user_id,
                date=iso_date,
                score=scores[-1],
                scores=scores,
                palette_id=existing_entry.palette_id if existing_entry else "classic",
                notes=notes if notes else (existing_entry.notes if existing_entry else None),
                tags=tags if tags else (existing_entry.tags if existing_entry else []),
                emotions=(
                    emotions if emotions else (existing_entry.emotions if existing_entry else [])
                ),
                habits=(
                    habits_map if habits_map else (existing_entry.habits if existing_entry else {})
                ),
                images=images if images else (existing_entry.images if existing_entry else []),
                created_at=existing_entry.created_at if existing_entry else now,
                updated_at=now,
                is_deleted=False,
            )
            entries_to_upsert.append(entry_schema)

        push_req = UnifiedSyncPushRequest(
            entries=entries_to_upsert,
            categories=new_categories,
            custom_tags=new_custom_tags,
        )
        res = await SyncService.push_unified(db, user_id, push_req)

        return BackupImportSummary(
            status="ok",
            detected_format="pawsitive_legacy_array",
            imported_entries=len(res.synced_entry_ids),
            imported_categories=len(res.synced_category_ids),
            imported_custom_tags=len(res.synced_tag_ids),
            server_timestamp=res.server_timestamp,
        )
