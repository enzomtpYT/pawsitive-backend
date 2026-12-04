import asyncio
import contextlib
import logging

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.database import get_session_factory
from src.core.security import now_ms
from src.models.entry import DayEntryModel, EntryAudioModel, EntryPhotoModel
from src.models.heart_rate import IngestionPauseModel, RateLimitEventModel, WatchPairCodeModel
from src.models.taxonomy import (
    CategoryModel,
    CustomPaletteModel,
    CustomTagModel,
    ReminderModel,
)
from src.models.user import OAuthDeviceCode, RefreshToken
from src.services.storage_service import get_storage_backend

logger = logging.getLogger("pawsitive.janitor")

_TOMBSTONE_RETENTION_MS = 90 * 86400 * 1000
_REFRESH_RETENTION_MS = 7 * 86400 * 1000
_RATE_LIMIT_RETENTION_MS = 3600 * 1000
_JANITOR_INTERVAL_SECONDS = 3600


class JanitorService:
    """Lightweight asyncio background janitor pruning expired tokens, tombstones & orphan media."""

    _task: asyncio.Task[None] | None = None

    @staticmethod
    async def run_once(db: AsyncSession) -> dict[str, int]:
        now = now_ms()
        rt_cutoff = now - _REFRESH_RETENTION_MS
        tombstone_cutoff = now - _TOMBSTONE_RETENTION_MS
        rate_cutoff = now - _RATE_LIMIT_RETENTION_MS

        rt_res = await db.execute(delete(RefreshToken).where(RefreshToken.expires_at < rt_cutoff))
        pair_res = await db.execute(
            delete(WatchPairCodeModel).where(WatchPairCodeModel.expires_at < now)
        )
        device_cutoff = now - _RATE_LIMIT_RETENTION_MS
        device_res = await db.execute(
            delete(OAuthDeviceCode).where(OAuthDeviceCode.expires_at < device_cutoff)
        )
        pause_res = await db.execute(
            delete(IngestionPauseModel).where(IngestionPauseModel.ends_at_ms < now)
        )
        rl_res = await db.execute(
            delete(RateLimitEventModel).where(RateLimitEventModel.occurred_at_ms < rate_cutoff)
        )

        tombstones_deleted = 0
        for model in (
            DayEntryModel,
            CategoryModel,
            CustomTagModel,
            CustomPaletteModel,
            ReminderModel,
        ):
            res = await db.execute(
                delete(model).where(
                    model.is_deleted.is_(True),
                    model.synced_at < tombstone_cutoff,
                )
            )
            tombstones_deleted += int(getattr(res, "rowcount", 0) or 0)

        # Prune >90d soft-deleted photo & audio rows and remove any remaining backing storage files
        orphan_stmt = select(EntryPhotoModel).where(
            EntryPhotoModel.is_deleted.is_(True),
            EntryPhotoModel.created_at < tombstone_cutoff,
        )
        orphan_rows = (await db.execute(orphan_stmt)).scalars().all()
        orphan_audio_stmt = select(EntryAudioModel).where(
            EntryAudioModel.is_deleted.is_(True),
            EntryAudioModel.created_at < tombstone_cutoff,
        )
        orphan_audio_rows = (await db.execute(orphan_audio_stmt)).scalars().all()

        orphan_keys = [r.storage_key for r in orphan_rows] + [
            r.storage_key for r in orphan_audio_rows
        ]
        for row in orphan_rows:
            await db.delete(row)
        for row in orphan_audio_rows:
            await db.delete(row)

        await db.commit()

        if orphan_keys:
            backend = get_storage_backend()
            for key in orphan_keys:
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(backend.delete_object, key)

        summary = {
            "refresh_tokens": int(getattr(rt_res, "rowcount", 0) or 0),
            "pair_codes": int(getattr(pair_res, "rowcount", 0) or 0),
            "device_codes": int(getattr(device_res, "rowcount", 0) or 0),
            "pauses": int(getattr(pause_res, "rowcount", 0) or 0),
            "rate_limits": int(getattr(rl_res, "rowcount", 0) or 0),
            "tombstones": tombstones_deleted,
            "orphaned_photos": len(orphan_rows),
            "orphaned_audio": len(orphan_audio_rows),
        }
        if any(summary.values()):
            logger.info("janitor_sweep_completed", extra={"structured": summary})
        return summary

    @classmethod
    def start_background_loop(cls, interval_seconds: int = _JANITOR_INTERVAL_SECONDS) -> None:
        if cls._task is not None and not cls._task.done():
            return

        async def _loop() -> None:
            while True:
                await asyncio.sleep(interval_seconds)
                try:
                    factory = get_session_factory()
                    async with factory() as db:
                        await cls.run_once(db)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("janitor_sweep_failed")

        cls._task = asyncio.create_task(_loop())

    @classmethod
    async def stop_background_loop(cls) -> None:
        if cls._task is not None and not cls._task.done():
            cls._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await cls._task
        cls._task = None
