import asyncio
import contextlib
import hmac
import json
import math
import os
import re
import secrets
import uuid
from collections.abc import Coroutine
from datetime import UTC, datetime
from typing import Any, ClassVar
from urllib.parse import parse_qs, urlparse

import httpx
import websockets
from fastapi import HTTPException, WebSocket, status
from sqlalchemy import delete, desc, func, literal_column, select, text
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.websockets import WebSocketDisconnect
from websockets.typing import Origin

from src.core.config import get_settings
from src.core.database import get_session_factory
from src.core.logging import log_security_audit
from src.core.security import generate_api_token, now_ms
from src.models.heart_rate import (
    HeartRateDailyRollupModel,
    HeartRateSampleModel,
    IngestionPauseModel,
    TelemetryWidgetModel,
    WatchPairCodeModel,
)
from src.models.user import ApiToken
from src.schemas.heart_rate import (
    BatteryLevelData,
    BatteryLevelPayload,
    BatteryLevelSample,
    DailyHeartRateHistoryResponse,
    DailyHeartRatePoint,
    HeartRateData,
    HeartRateSample,
    HeartRateStatisticsResponse,
    IngestionPausePayload,
    IntradayHeartRatePoint,
    IntradayHeartRateResponse,
    SessionBridgeStatusResponse,
    WatchPairInitResponse,
    WatchPairPollResponse,
    WidgetCreateRequest,
    WidgetEntitySchema,
    WidgetUpdateRequest,
)
from src.services.rate_limit_service import RateLimitService

SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_RELAY_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}(:\d{1,5})?$")


def _get_relay_bridge_host() -> str:
    settings = get_settings()
    raw = (settings.relay_bridge_host or os.getenv("RELAY_BRIDGE_HOST", "")).strip()
    if not raw or not _RELAY_HOST_RE.match(raw):
        return ""
    return raw


def _get_relay_bridge_key() -> str:
    settings = get_settings()
    return (settings.relay_bridge_key or os.getenv("RELAY_BRIDGE_KEY", "")).strip()


def extract_session_id(raw_input: str) -> str:
    cleaned = raw_input.strip()
    if cleaned.lower().startswith("session id:"):
        cleaned = cleaned.split(":", 1)[1].strip()
    if cleaned.startswith(("http://", "https://")):
        parsed = urlparse(cleaned)
        if ".." in parsed.path.split("/"):
            return ""
        qs = parse_qs(parsed.query)
        if qs.get("id"):
            return qs["id"][0].strip()
        segments = [seg.strip() for seg in parsed.path.split("/") if seg.strip()]
        if segments:
            return segments[-1]
    return cleaned


def parse_session_bridge_frame(raw_frame: str | dict[str, Any]) -> int | None:
    try:
        data: dict[str, Any] = json.loads(raw_frame) if isinstance(raw_frame, str) else raw_frame
    except (ValueError, TypeError):
        return None

    if not isinstance(data, dict):
        return None

    event = data.get("event")
    payload = data.get("payload")
    if event == "hr_update" and isinstance(payload, dict):
        raw_hr = payload.get("hr") if payload.get("hr") is not None else payload.get("heartRate")
        if isinstance(raw_hr, (int, float)) and 0 < round(raw_hr) <= 300:
            return round(raw_hr)
        if isinstance(raw_hr, str) and raw_hr.strip().isdigit():
            val = int(raw_hr.strip())
            if 0 < val <= 300:
                return val

    if isinstance(payload, dict) and payload.get("hr") is not None:
        raw_hr = payload.get("hr")
        if isinstance(raw_hr, (int, float)) and 0 < round(raw_hr) <= 300:
            return round(raw_hr)

    direct_hr = data.get("heartRate") if data.get("heartRate") is not None else data.get("hr")
    if isinstance(direct_hr, (int, float)) and 0 < round(direct_hr) <= 300:
        return round(direct_hr)
    if isinstance(direct_hr, str) and direct_hr.strip().isdigit():
        val = int(direct_hr.strip())
        if 0 < val <= 300:
            return val

    return None


def _ms_to_iso8601(ms: int) -> str:
    dt = datetime.fromtimestamp(ms / 1000.0, tz=UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def compute_rmssd(rr_intervals_ms: list[float]) -> float | None:
    """Compute RMSSD (Root Mean Square of Successive Differences) in ms from valid RR intervals."""
    if len(rr_intervals_ms) < 2:
        return None
    diffs_sq = [
        (rr_intervals_ms[i] - rr_intervals_ms[i - 1]) ** 2 for i in range(1, len(rr_intervals_ms))
    ]
    rmssd = math.sqrt(sum(diffs_sq) / len(diffs_sq))
    if not math.isfinite(rmssd) or not (1.0 <= rmssd <= 300.0):
        return None
    return round(rmssd, 2)


def validate_hrv_fields(
    rr_intervals_ms: list[float] | None,
    hrv_rmssd: float | None,
) -> tuple[list[float] | None, float | None, bool]:
    """Validate optional RR intervals (250..2500ms, max 120) and HRV RMSSD (1..300ms).

    Returns (clean_rr, resolved_rmssd, is_valid).
    """
    clean_rr: list[float] | None = None
    if rr_intervals_ms is not None:
        if len(rr_intervals_ms) > 120:
            return None, None, False
        parsed_rr: list[float] = []
        for val in rr_intervals_ms:
            if not isinstance(val, (int, float)) or isinstance(val, bool):
                return None, None, False
            fval = float(val)
            if not math.isfinite(fval) or not (250.0 <= fval <= 2500.0):
                return None, None, False
            parsed_rr.append(round(fval, 2))
        clean_rr = parsed_rr if parsed_rr else None

    resolved_rmssd: float | None = None
    if hrv_rmssd is not None:
        if (
            not isinstance(hrv_rmssd, (int, float))
            or isinstance(hrv_rmssd, bool)
            or not math.isfinite(float(hrv_rmssd))
            or not (1.0 <= float(hrv_rmssd) <= 300.0)
        ):
            return None, None, False
        resolved_rmssd = round(float(hrv_rmssd), 2)
    elif clean_rr is not None and len(clean_rr) >= 2:
        resolved_rmssd = compute_rmssd(clean_rr)

    return clean_rr, resolved_rmssd, True


class HeartRateService:
    """In-memory telemetry broadcast hub, DB persistence, widget manager, and cache."""

    MAX_SUBSCRIBERS_PER_USER: ClassVar[int] = 15
    MAX_WIDGET_SUBSCRIBERS_PER_USER: ClassVar[int] = 30
    MAX_ACTIVE_PAIR_CODES: ClassVar[int] = 1000
    FANOUT_QUEUE_MAX_SIZE: ClassVar[int] = 2048

    _latest_samples: ClassVar[dict[str, HeartRateSample]] = {}
    _latest_battery: ClassVar[dict[str, BatteryLevelSample]] = {}
    _ingestion_pauses: ClassVar[dict[str, tuple[int, IngestionPausePayload]]] = {}
    _subscribers: ClassVar[dict[str, set[tuple[WebSocket, str, bool]]]] = {}
    _v2_subscribers: ClassVar[dict[str, dict[WebSocket, tuple[frozenset[str], bool]]]] = {}
    _bridge_tasks: ClassVar[dict[str, asyncio.Task[None]]] = {}
    _bridge_states: ClassVar[dict[str, SessionBridgeStatusResponse]] = {}
    _lock: ClassVar[asyncio.Lock | None] = None
    _fanout_queue: ClassVar[asyncio.Queue[Coroutine[Any, Any, Any]] | None] = None
    _fanout_worker: ClassVar[asyncio.Task[None] | None] = None
    _fanout_loop: ClassVar[asyncio.AbstractEventLoop | None] = None

    @classmethod
    def _get_lock(cls) -> asyncio.Lock:
        if cls._lock is None:
            cls._lock = asyncio.Lock()
        return cls._lock

    @classmethod
    def _ensure_fanout_worker(cls) -> asyncio.Queue[Coroutine[Any, Any, Any]]:
        loop = asyncio.get_running_loop()
        if (
            cls._fanout_queue is None
            or cls._fanout_loop is not loop
            or cls._fanout_worker is None
            or cls._fanout_worker.done()
        ):
            cls._fanout_loop = loop
            cls._fanout_queue = asyncio.Queue(maxsize=cls.FANOUT_QUEUE_MAX_SIZE)

            async def _drain(queue: asyncio.Queue[Coroutine[Any, Any, Any]]) -> None:
                while True:
                    coro = await queue.get()
                    try:
                        await coro
                    except Exception:
                        pass
                    finally:
                        queue.task_done()

            cls._fanout_worker = asyncio.create_task(_drain(cls._fanout_queue))
        return cls._fanout_queue

    @classmethod
    def _enqueue_ws_fanout(cls, coro: Coroutine[Any, Any, Any]) -> None:
        """Schedule WS fanout asynchronously so slow WS clients never stall HTTP commits."""
        try:
            queue = cls._ensure_fanout_worker()
            queue.put_nowait(coro)
        except (RuntimeError, asyncio.QueueFull):
            coro.close()

    @classmethod
    async def get_active_pause_async(
        cls, user_id: str, db: AsyncSession | None = None
    ) -> IngestionPausePayload | None:
        now = now_ms()
        cached = cls._ingestion_pauses.get(user_id)
        if cached is not None:
            ends_at_ms, pause = cached
            if now < ends_at_ms:
                return pause
            cls._ingestion_pauses.pop(user_id, None)

        if db is not None:
            row = await db.get(IngestionPauseModel, user_id)
            if row is not None:
                if now >= row.ends_at_ms:
                    await db.delete(row)
                    await db.commit()
                    return None
                pause = IngestionPausePayload(
                    id=row.pause_id,
                    started_at=_ms_to_iso8601(row.started_at_ms),
                    ends_at=_ms_to_iso8601(row.ends_at_ms),
                )
                cls._ingestion_pauses[user_id] = (row.ends_at_ms, pause)
                return pause
        return None

    @classmethod
    def get_active_pause(cls, user_id: str) -> IngestionPausePayload | None:
        entry = cls._ingestion_pauses.get(user_id)
        if entry is None:
            return None
        ends_at_ms, pause = entry
        if now_ms() >= ends_at_ms:
            del cls._ingestion_pauses[user_id]
            return None
        return pause

    @classmethod
    async def set_ingestion_pause(
        cls,
        user_id: str,
        duration_seconds: int,
        db: AsyncSession | None = None,
    ) -> IngestionPausePayload:
        start_ms = now_ms()
        end_ms = start_ms + (duration_seconds * 1000)
        pause_id = str(uuid.uuid4())
        pause = IngestionPausePayload(
            id=pause_id,
            started_at=_ms_to_iso8601(start_ms),
            ends_at=_ms_to_iso8601(end_ms),
        )
        if db is not None:
            existing = await db.get(IngestionPauseModel, user_id)
            if existing is None:
                db.add(
                    IngestionPauseModel(
                        user_id=user_id,
                        pause_id=pause_id,
                        started_at_ms=start_ms,
                        ends_at_ms=end_ms,
                    )
                )
            else:
                existing.pause_id = pause_id
                existing.started_at_ms = start_ms
                existing.ends_at_ms = end_ms
            await db.commit()

        cls._ingestion_pauses[user_id] = (end_ms, pause)
        cls._enqueue_ws_fanout(
            cls.broadcast_v2_event(
                user_id=user_id,
                event_type="ingestion_pause",
                timestamp_ms=start_ms,
                payload_key="ingestionPause",
                payload_value=pause.model_dump(),
            )
        )
        return pause

    @classmethod
    async def clear_ingestion_pause(
        cls,
        user_id: str,
        db: AsyncSession | None = None,
    ) -> None:
        cls._ingestion_pauses.pop(user_id, None)
        if db is not None:
            row = await db.get(IngestionPauseModel, user_id)
            if row is not None:
                await db.delete(row)
                await db.commit()
        cls._enqueue_ws_fanout(
            cls.broadcast_v2_event(
                user_id=user_id,
                event_type="ingestion_pause",
                timestamp_ms=now_ms(),
                payload_key="ingestionPause",
                payload_value={"paused": False, "ends_at": None, "cleared": True},
            )
        )

    @classmethod
    async def _upsert_daily_rollups(
        cls,
        db: AsyncSession,
        user_id: str,
        hr_points: list[tuple[int, int, float | None]],
    ) -> None:
        """Incrementally maintain heart_rate_daily_rollups for (measured_at_ms, bpm, hrv_rmssd)."""
        if not hr_points:
            return
        grouped: dict[str, list[tuple[int, int, float | None]]] = {}
        for ts_ms, bpm, hrv in sorted(hr_points, key=lambda x: x[0]):
            date_key = datetime.fromtimestamp(ts_ms / 1000.0, tz=UTC).strftime("%Y-%m-%d")
            grouped.setdefault(date_key, []).append((ts_ms, bpm, hrv))

        dates = list(grouped.keys())
        stmt = select(HeartRateDailyRollupModel).where(
            HeartRateDailyRollupModel.user_id == user_id,
            HeartRateDailyRollupModel.date.in_(dates),
        )
        existing_map = {r.date: r for r in (await db.execute(stmt)).scalars().all()}
        stamp = now_ms()

        for date_key, pts in grouped.items():
            row = existing_map.get(date_key)
            prev_ts = row.last_measured_at if row is not None else 0
            zone_ms = {"resting": 0, "light": 0, "cardio": 0, "peak": 0}
            hrv_vals: list[float] = []
            for ts_ms, bpm, hrv in pts:
                if prev_ts > 0:
                    raw_delta = ts_ms - prev_ts
                    delta_ms = raw_delta if 0 < raw_delta <= 60_000 else 1000
                else:
                    delta_ms = 1000
                prev_ts = max(prev_ts, ts_ms)
                if bpm < 95:
                    zone_ms["resting"] += delta_ms
                elif bpm < 120:
                    zone_ms["light"] += delta_ms
                elif bpm < 145:
                    zone_ms["cardio"] += delta_ms
                else:
                    zone_ms["peak"] += delta_ms
                if hrv is not None:
                    hrv_vals.append(hrv)

            bpms = [b for _, b, _ in pts]
            sorted_bpms = sorted(bpms)
            batch_hrv_sum = sum(hrv_vals)
            batch_hrv_cnt = len(hrv_vals)
            if row is None:
                p10_idx = max(0, min(len(sorted_bpms) - 1, int(len(sorted_bpms) * 0.10)))
                avg_hrv = round(batch_hrv_sum / batch_hrv_cnt, 1) if batch_hrv_cnt > 0 else None
                row = HeartRateDailyRollupModel(
                    user_id=user_id,
                    date=date_key,
                    min_bpm=sorted_bpms[0],
                    max_bpm=sorted_bpms[-1],
                    sum_bpm=sum(bpms),
                    sample_count=len(bpms),
                    resting_bpm=sorted_bpms[p10_idx],
                    zone_resting_min=zone_ms["resting"] / 60_000.0,
                    zone_light_min=zone_ms["light"] / 60_000.0,
                    zone_cardio_min=zone_ms["cardio"] / 60_000.0,
                    zone_peak_min=zone_ms["peak"] / 60_000.0,
                    hrv_sum=batch_hrv_sum,
                    hrv_sample_count=batch_hrv_cnt,
                    avg_hrv_rmssd=avg_hrv,
                    last_measured_at=prev_ts,
                    updated_at=stamp,
                )
                db.add(row)
                existing_map[date_key] = row
            else:
                row.min_bpm = min(row.min_bpm, sorted_bpms[0])
                row.max_bpm = max(row.max_bpm, sorted_bpms[-1])
                row.sum_bpm += sum(bpms)
                row.sample_count += len(bpms)
                row.resting_bpm = min(row.resting_bpm, sorted_bpms[0])
                row.zone_resting_min += zone_ms["resting"] / 60_000.0
                row.zone_light_min += zone_ms["light"] / 60_000.0
                row.zone_cardio_min += zone_ms["cardio"] / 60_000.0
                row.zone_peak_min += zone_ms["peak"] / 60_000.0
                if batch_hrv_cnt > 0:
                    row.hrv_sum += batch_hrv_sum
                    row.hrv_sample_count += batch_hrv_cnt
                    row.avg_hrv_rmssd = round(row.hrv_sum / row.hrv_sample_count, 1)
                row.last_measured_at = prev_ts
                row.updated_at = stamp

    @classmethod
    async def record_telemetry(
        cls,
        user_id: str,
        heart_rate: int | None,
        battery_percent: int | None,
        measured_at: int,
        db: AsyncSession | None = None,
        rr_intervals_ms: list[float] | None = None,
        hrv_rmssd: float | None = None,
    ) -> HeartRateSample | None:
        if await cls.get_active_pause_async(user_id, db=db) is not None:
            return None

        valid_hr = heart_rate if (heart_rate is not None and 1 <= heart_rate <= 300) else None
        valid_bat = (
            battery_percent
            if (battery_percent is not None and 0 <= battery_percent <= 100)
            else None
        )
        clean_rr, resolved_rmssd, hrv_ok = validate_hrv_fields(rr_intervals_ms, hrv_rmssd)
        if not hrv_ok:
            clean_rr, resolved_rmssd = None, None

        if valid_hr is None and valid_bat is None:
            return None

        sample: HeartRateSample | None = None
        if valid_hr is not None:
            sample = HeartRateSample(
                measured_at=measured_at,
                data=HeartRateData(heart_rate=valid_hr),
            )
            cls._latest_samples[user_id] = sample

        if valid_bat is not None:
            bat_sample = BatteryLevelSample(
                measured_at=measured_at,
                data=BatteryLevelData(
                    battery_level=BatteryLevelPayload(percent=valid_bat),
                ),
            )
            cls._latest_battery[user_id] = bat_sample

        if db is not None:
            db_sample = HeartRateSampleModel(
                user_id=user_id,
                bpm=valid_hr if valid_hr is not None else 0,
                battery_percent=valid_bat,
                rr_intervals_ms=clean_rr,
                hrv_rmssd=resolved_rmssd,
                measured_at=measured_at,
            )
            db.add(db_sample)
            if valid_hr is not None:
                await cls._upsert_daily_rollups(
                    db, user_id, [(measured_at, valid_hr, resolved_rmssd)]
                )
            await db.commit()

        # Decouple WS fanout from HTTP DB commit latency via background fanout queue
        if sample is not None and valid_hr is not None:
            v2_hr_payload: dict[str, Any] = {"bpm": valid_hr}
            if resolved_rmssd is not None:
                v2_hr_payload["hrv_rmssd"] = resolved_rmssd
            cls._enqueue_ws_fanout(cls.broadcast_sample(user_id, sample))
            cls._enqueue_ws_fanout(
                cls.broadcast_v2_event(
                    user_id=user_id,
                    event_type="heart_rate",
                    timestamp_ms=measured_at,
                    payload_key="heartRate",
                    payload_value=v2_hr_payload,
                )
            )

        if valid_bat is not None:
            cls._enqueue_ws_fanout(
                cls.broadcast_v2_event(
                    user_id=user_id,
                    event_type="battery_level",
                    timestamp_ms=measured_at,
                    payload_key="batteryLevel",
                    payload_value={"percent": valid_bat},
                )
            )

        return sample

    @classmethod
    async def record_batch_telemetry(
        cls,
        user_id: str,
        items: list[tuple[int, int | None, int | None, list[float] | None, float | None]],
        db: AsyncSession,
    ) -> tuple[int, int]:
        """Bulk-ingest up to 500 validated telemetry rows (HR, battery, optional RR/HRV)."""
        if await cls.get_active_pause_async(user_id, db=db) is not None:
            return 0, len(items)

        accepted = 0
        rejected = 0
        db_rows: list[HeartRateSampleModel] = []
        hr_points: list[tuple[int, int, float | None]] = []
        latest_hr: tuple[int, int, float | None] | None = None
        latest_bat: tuple[int, int] | None = None

        for measured_at, raw_hr, raw_bat, raw_rr, raw_hrv in items:
            if raw_hr is not None and not (1 <= raw_hr <= 300):
                rejected += 1
                continue
            if raw_bat is not None and not (0 <= raw_bat <= 100):
                rejected += 1
                continue
            clean_rr, resolved_rmssd, hrv_ok = validate_hrv_fields(raw_rr, raw_hrv)
            if not hrv_ok:
                rejected += 1
                continue
            if raw_hr is None and raw_bat is None:
                rejected += 1
                continue

            db_rows.append(
                HeartRateSampleModel(
                    user_id=user_id,
                    bpm=raw_hr if raw_hr is not None else 0,
                    battery_percent=raw_bat,
                    rr_intervals_ms=clean_rr,
                    hrv_rmssd=resolved_rmssd,
                    measured_at=measured_at,
                )
            )
            accepted += 1
            if raw_hr is not None:
                hr_points.append((measured_at, raw_hr, resolved_rmssd))
                if latest_hr is None or measured_at >= latest_hr[0]:
                    latest_hr = (measured_at, raw_hr, resolved_rmssd)
            if raw_bat is not None and (latest_bat is None or measured_at >= latest_bat[0]):
                latest_bat = (measured_at, raw_bat)

        if db_rows:
            db.add_all(db_rows)
            if hr_points:
                await cls._upsert_daily_rollups(db, user_id, hr_points)
            await db.commit()

        if latest_hr is not None:
            ts_ms, bpm, hrv_val = latest_hr
            sample = HeartRateSample(measured_at=ts_ms, data=HeartRateData(heart_rate=bpm))
            prev = cls._latest_samples.get(user_id)
            if prev is None or ts_ms >= prev.measured_at:
                cls._latest_samples[user_id] = sample
            v2_hr_payload: dict[str, Any] = {"bpm": bpm}
            if hrv_val is not None:
                v2_hr_payload["hrv_rmssd"] = hrv_val
            cls._enqueue_ws_fanout(cls.broadcast_sample(user_id, sample))
            cls._enqueue_ws_fanout(
                cls.broadcast_v2_event(
                    user_id=user_id,
                    event_type="heart_rate",
                    timestamp_ms=ts_ms,
                    payload_key="heartRate",
                    payload_value=v2_hr_payload,
                )
            )

        if latest_bat is not None:
            ts_ms, pct = latest_bat
            bat_sample = BatteryLevelSample(
                measured_at=ts_ms,
                data=BatteryLevelData(battery_level=BatteryLevelPayload(percent=pct)),
            )
            prev_bat = cls._latest_battery.get(user_id)
            if prev_bat is None or ts_ms >= prev_bat.measured_at:
                cls._latest_battery[user_id] = bat_sample
            cls._enqueue_ws_fanout(
                cls.broadcast_v2_event(
                    user_id=user_id,
                    event_type="battery_level",
                    timestamp_ms=ts_ms,
                    payload_key="batteryLevel",
                    payload_value={"percent": pct},
                )
            )

        return accepted, rejected

    @classmethod
    async def record_sample(
        cls,
        user_id: str,
        heart_rate: int,
        measured_at: int,
        db: AsyncSession | None = None,
    ) -> HeartRateSample | None:
        return await cls.record_telemetry(
            user_id=user_id,
            heart_rate=heart_rate,
            battery_percent=None,
            measured_at=measured_at,
            db=db,
        )

    @classmethod
    async def get_latest_sample(
        cls, user_id: str, db: AsyncSession | None = None
    ) -> HeartRateSample | None:
        if user_id in cls._latest_samples:
            return cls._latest_samples[user_id]

        if db is not None:
            stmt = (
                select(HeartRateSampleModel)
                .where(
                    HeartRateSampleModel.user_id == user_id,
                    HeartRateSampleModel.bpm > 0,
                )
                .order_by(desc(HeartRateSampleModel.measured_at))
                .limit(1)
            )
            result = await db.execute(stmt)
            latest_row = result.scalar_one_or_none()
            if latest_row is not None:
                cached = HeartRateSample(
                    measured_at=latest_row.measured_at,
                    data=HeartRateData(heart_rate=latest_row.bpm),
                )
                cls._latest_samples[user_id] = cached
                return cached

        return None

    @classmethod
    async def get_latest_battery(
        cls, user_id: str, db: AsyncSession | None = None
    ) -> BatteryLevelSample | None:
        if user_id in cls._latest_battery:
            return cls._latest_battery[user_id]

        if db is not None:
            stmt = (
                select(HeartRateSampleModel)
                .where(
                    HeartRateSampleModel.user_id == user_id,
                    HeartRateSampleModel.battery_percent.is_not(None),
                )
                .order_by(desc(HeartRateSampleModel.measured_at))
                .limit(1)
            )
            result = await db.execute(stmt)
            latest_row = result.scalar_one_or_none()
            if latest_row is not None and latest_row.battery_percent is not None:
                cached = BatteryLevelSample(
                    measured_at=latest_row.measured_at,
                    data=BatteryLevelData(
                        battery_level=BatteryLevelPayload(percent=latest_row.battery_percent)
                    ),
                )
                cls._latest_battery[user_id] = cached
                return cached

        return None

    @classmethod
    async def get_statistics(
        cls, user_id: str, time_range: str, db: AsyncSession
    ) -> HeartRateStatisticsResponse:
        range_hours = {"24h": 24, "7d": 24 * 7, "30d": 24 * 30}.get(time_range)
        if range_hours is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="no_supported_time_range_24h_7d_30d",
            )

        cutoff_ms = now_ms() - (range_hours * 3600 * 1000)

        # Push time-series aggregation into PostgreSQL SQL (avoids loading raw rows)
        bind = db.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            pg_stmt = text(
                """
                WITH ordered AS (
                    SELECT
                        bpm,
                        measured_at,
                        LAG(measured_at) OVER (ORDER BY measured_at ASC) AS prev_ts
                    FROM heart_rate_samples
                    WHERE user_id = :uid AND bpm > 0 AND measured_at >= :cutoff_ms
                )
                SELECT
                    COUNT(*)::bigint AS cnt,
                    MAX(bpm)::int AS max_bpm,
                    MIN(bpm)::int AS min_bpm,
                    AVG(bpm)::float AS avg_bpm,
                    COALESCE(
                        SUM(
                            CASE
                                WHEN prev_ts IS NULL THEN 0
                                WHEN (measured_at - prev_ts) > 0
                                     AND (measured_at - prev_ts) <= 60000
                                    THEN (measured_at - prev_ts)
                                ELSE 1000
                            END
                        ),
                        0
                    )::bigint AS duration_ms
                FROM ordered
                """
            )
            agg = (await db.execute(pg_stmt, {"uid": user_id, "cutoff_ms": cutoff_ms})).one()
            cnt = int(agg.cnt or 0)
            if cnt == 0:
                return HeartRateStatisticsResponse(
                    maximum_beats_per_minute=0,
                    minimum_beats_per_minute=0,
                    average_beats_per_minute=0,
                    streamed_duration_in_seconds=0,
                    calories_burned_in_kcal=0,
                )
            max_bpm = int(agg.max_bpm)
            min_bpm = int(agg.min_bpm)
            avg_bpm = round(float(agg.avg_bpm))
            duration_ms = 1000 if cnt == 1 else int(agg.duration_ms or 0)
            duration_sec = max(1, duration_ms // 1000)
            kcal_per_min = max(1.2, (avg_bpm - 50) * 0.09)
            calories = round(kcal_per_min * (duration_sec / 60.0))
            return HeartRateStatisticsResponse(
                maximum_beats_per_minute=max_bpm,
                minimum_beats_per_minute=min_bpm,
                average_beats_per_minute=avg_bpm,
                streamed_duration_in_seconds=duration_sec,
                calories_burned_in_kcal=calories,
            )

        stmt = (
            select(HeartRateSampleModel.measured_at, HeartRateSampleModel.bpm)
            .where(
                HeartRateSampleModel.user_id == user_id,
                HeartRateSampleModel.bpm > 0,
                HeartRateSampleModel.measured_at >= cutoff_ms,
            )
            .order_by(HeartRateSampleModel.measured_at.asc())
        )
        rows = (await db.execute(stmt)).all()
        if not rows:
            return HeartRateStatisticsResponse(
                maximum_beats_per_minute=0,
                minimum_beats_per_minute=0,
                average_beats_per_minute=0,
                streamed_duration_in_seconds=0,
                calories_burned_in_kcal=0,
            )

        bpms = [int(bpm) for _, bpm in rows]
        max_bpm = max(bpms)
        min_bpm = min(bpms)
        avg_bpm = round(sum(bpms) / len(bpms))

        # Estimate active streaming duration by summing contiguous intervals (<= 60s gap)
        duration_ms = 0
        for i in range(1, len(rows)):
            delta = int(rows[i][0]) - int(rows[i - 1][0])
            if 0 < delta <= 60_000:
                duration_ms += delta
            else:
                duration_ms += 1000
        if len(rows) == 1:
            duration_ms = 1000

        duration_sec = max(1, duration_ms // 1000)
        # Approximate energy expenditure (kcal) from average heart rate and duration
        kcal_per_min = max(1.2, (avg_bpm - 50) * 0.09)
        calories = round(kcal_per_min * (duration_sec / 60.0))

        return HeartRateStatisticsResponse(
            maximum_beats_per_minute=max_bpm,
            minimum_beats_per_minute=min_bpm,
            average_beats_per_minute=avg_bpm,
            streamed_duration_in_seconds=duration_sec,
            calories_burned_in_kcal=calories,
        )

    @classmethod
    async def _backfill_daily_rollups_if_empty(cls, user_id: str, db: AsyncSession) -> None:
        """Lazy one-time backfill of heart_rate_daily_rollups for pre-existing raw samples."""
        has_rollup = (
            await db.execute(
                select(HeartRateDailyRollupModel.date)
                .where(HeartRateDailyRollupModel.user_id == user_id)
                .limit(1)
            )
        ).scalar_one_or_none()
        if has_rollup is not None:
            return

        rows = (
            await db.execute(
                select(
                    HeartRateSampleModel.measured_at,
                    HeartRateSampleModel.bpm,
                    HeartRateSampleModel.hrv_rmssd,
                )
                .where(HeartRateSampleModel.user_id == user_id, HeartRateSampleModel.bpm > 0)
                .order_by(HeartRateSampleModel.measured_at.asc())
            )
        ).all()
        if not rows:
            return

        await cls._upsert_daily_rollups(
            db=db,
            user_id=user_id,
            hr_points=[
                (int(ts), int(bpm), float(hrv) if hrv is not None else None)
                for ts, bpm, hrv in rows
            ],
        )
        await db.commit()

    @classmethod
    async def get_daily_history(
        cls, user_id: str, days: int | None, db: AsyncSession
    ) -> DailyHeartRateHistoryResponse:
        await cls._backfill_daily_rollups_if_empty(user_id, db)

        stmt = select(HeartRateDailyRollupModel).where(
            HeartRateDailyRollupModel.user_id == user_id,
            HeartRateDailyRollupModel.sample_count > 0,
        )
        if days is not None:
            cutoff_ms = now_ms() - (days * 24 * 3600 * 1000)
            cutoff_date = datetime.fromtimestamp(cutoff_ms / 1000.0, tz=UTC).strftime("%Y-%m-%d")
            stmt = stmt.where(HeartRateDailyRollupModel.date >= cutoff_date)
        stmt = stmt.order_by(HeartRateDailyRollupModel.date.asc())

        rows = (await db.execute(stmt)).scalars().all()
        return DailyHeartRateHistoryResponse(
            days=[
                DailyHeartRatePoint(
                    date=r.date,
                    min_bpm=r.min_bpm,
                    avg_bpm=round(r.sum_bpm / r.sample_count, 1),
                    max_bpm=r.max_bpm,
                    resting_bpm=r.resting_bpm,
                    sample_count=r.sample_count,
                    zone_resting_min=round(r.zone_resting_min, 1),
                    zone_light_min=round(r.zone_light_min, 1),
                    zone_cardio_min=round(r.zone_cardio_min, 1),
                    zone_peak_min=round(r.zone_peak_min, 1),
                    avg_hrv_rmssd=(
                        round(r.avg_hrv_rmssd, 1) if r.avg_hrv_rmssd is not None else None
                    ),
                )
                for r in rows
            ]
        )

    @classmethod
    async def get_intraday_history(
        cls,
        user_id: str,
        from_ms: int | None,
        to_ms: int | None,
        bucket: str,
        db: AsyncSession,
    ) -> IntradayHeartRateResponse:
        bucket_sizes = {"1m": 60_000, "5m": 300_000, "1h": 3_600_000}
        bucket_ms = bucket_sizes.get(bucket)
        if bucket_ms is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Unsupported bucket. Expected '1m', '5m', or '1h'.",
            )

        now = now_ms()
        resolved_to = to_ms if to_ms is not None else now
        resolved_from = from_ms if from_ms is not None else (resolved_to - 24 * 3600 * 1000)
        if resolved_from > resolved_to:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="'from' timestamp must be less than or equal to 'to'",
            )
        if (resolved_to - resolved_from) > (31 * 24 * 3600 * 1000):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Intraday query range cannot exceed 31 days",
            )

        bucket_expr = literal_column(f"(CAST(measured_at / {bucket_ms} AS BIGINT) * {bucket_ms})")
        stmt = (
            select(
                bucket_expr.label("bucket_start_ms"),
                func.min(HeartRateSampleModel.bpm).label("min_bpm"),
                func.avg(HeartRateSampleModel.bpm).label("avg_bpm"),
                func.max(HeartRateSampleModel.bpm).label("max_bpm"),
                func.count(HeartRateSampleModel.id).label("sample_count"),
            )
            .where(
                HeartRateSampleModel.user_id == user_id,
                HeartRateSampleModel.bpm > 0,
                HeartRateSampleModel.measured_at >= resolved_from,
                HeartRateSampleModel.measured_at <= resolved_to,
            )
            .group_by(bucket_expr)
            .order_by(bucket_expr.asc())
        )
        rows = (await db.execute(stmt)).all()
        return IntradayHeartRateResponse(
            bucket=bucket,
            from_ms=resolved_from,
            to_ms=resolved_to,
            points=[
                IntradayHeartRatePoint(
                    bucket_start_ms=int(r.bucket_start_ms),
                    min_bpm=int(r.min_bpm),
                    avg_bpm=round(float(r.avg_bpm), 1),
                    max_bpm=int(r.max_bpm),
                    sample_count=int(r.sample_count),
                )
                for r in rows
            ],
        )

    @classmethod
    async def init_watch_pairing(
        cls,
        db: AsyncSession,
        client_ip: str,
    ) -> WatchPairInitResponse:
        await RateLimitService.enforce(
            db=db,
            bucket="pair_init",
            key=client_ip,
            limit=10,
            window_seconds=60,
            detail="Too many pairing initialization requests. Please slow down.",
        )

        now = now_ms()
        await db.execute(delete(WatchPairCodeModel).where(WatchPairCodeModel.expires_at < now))
        active_count = int(
            (await db.execute(select(func.count()).select_from(WatchPairCodeModel))).scalar_one()
            or 0
        )
        if active_count >= cls.MAX_ACTIVE_PAIR_CODES:
            await db.commit()
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Pairing capacity temporarily reached. Please try again shortly.",
            )

        code: str | None = None
        for _ in range(25):
            candidate = f"{secrets.randbelow(900000) + 100000}"
            if await db.get(WatchPairCodeModel, candidate) is None:
                code = candidate
                break
        if code is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Unable to allocate a unique pairing code",
            )

        device_secret = secrets.token_urlsafe(32)
        db.add(
            WatchPairCodeModel(
                code=code,
                device_secret=device_secret,
                access_token=None,
                server_url=None,
                expires_at=now + 600_000,
                created_at=now,
            )
        )
        await db.commit()
        return WatchPairInitResponse(code=code, device_secret=device_secret, expires_in=600)

    @classmethod
    async def poll_watch_pairing(
        cls,
        db: AsyncSession,
        code: str,
        device_secret: str | None,
        client_ip: str,
    ) -> WatchPairPollResponse:
        failures = await RateLimitService.check_window_count(db, "pair_poll_fail", client_ip, 60)
        if failures >= 10:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed pairing attempts. Please slow down.",
                headers={"Retry-After": "60"},
            )

        clean_code = code.strip()
        row = await db.get(WatchPairCodeModel, clean_code)
        now = now_ms()
        if row is None or row.expires_at < now:
            if row is not None:
                await db.delete(row)
                await db.commit()
            await RateLimitService.record_event(db, "pair_poll_fail", client_ip)
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Pairing code expired or invalid",
            )

        if not device_secret or not hmac.compare_digest(device_secret, row.device_secret):
            await RateLimitService.record_event(db, "pair_poll_fail", client_ip)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or missing device_secret for pairing code",
            )

        if row.access_token:
            tok = row.access_token
            srv = row.server_url
            await db.delete(row)
            await db.commit()
            return WatchPairPollResponse(status="approved", access_token=tok, server_url=srv)
        return WatchPairPollResponse(status="pending")

    @classmethod
    async def approve_watch_pairing(
        cls,
        db: AsyncSession,
        user_id: str,
        code: str,
        device_name: str,
        origin: str,
        scopes: list[str],
    ) -> dict[str, str]:
        clean_code = code.strip()
        row = await db.get(WatchPairCodeModel, clean_code)
        now = now_ms()
        if row is None or row.expires_at < now:
            if row is not None:
                await db.delete(row)
                await db.commit()
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Pairing code expired or not found",
            )

        raw_pat, prefix, token_hash = generate_api_token()
        api_token = ApiToken(
            user_id=user_id,
            name=f"Wear OS ({device_name[:40]})",
            token_prefix=prefix,
            token_hash=token_hash,
            scopes=list(scopes),
            expires_at=now + (365 * 86400 * 1000),
            is_revoked=False,
            created_at=now,
        )
        db.add(api_token)
        row.access_token = raw_pat
        row.server_url = origin
        await db.commit()
        log_security_audit(
            "watch_pair_approved",
            user_id=user_id,
            detail={"device_name": device_name[:40], "token_prefix": prefix},
        )
        return {"status": "approved", "code": clean_code}

    @classmethod
    async def list_widgets(cls, user_id: str, db: AsyncSession) -> list[WidgetEntitySchema]:
        stmt = (
            select(TelemetryWidgetModel)
            .where(TelemetryWidgetModel.user_id == user_id)
            .order_by(TelemetryWidgetModel.created_at.asc())
        )
        rows = (await db.execute(stmt)).scalars().all()
        return [WidgetEntitySchema.model_validate(r) for r in rows]

    @classmethod
    async def create_widget(
        cls, user_id: str, req: WidgetCreateRequest, db: AsyncSession
    ) -> WidgetEntitySchema:
        now = now_ms()
        widget = TelemetryWidgetModel(
            id=str(uuid.uuid4()),
            user_id=user_id,
            meta_id=req.meta_id,
            name=req.name,
            configuration=req.configuration,
            premium=False,
            created_at=now,
            updated_at=now,
        )
        db.add(widget)
        await db.commit()
        await db.refresh(widget)
        return WidgetEntitySchema.model_validate(widget)

    @classmethod
    async def update_widget(
        cls,
        user_id: str,
        widget_id: str,
        req: WidgetUpdateRequest,
        db: AsyncSession,
    ) -> WidgetEntitySchema:
        stmt = select(TelemetryWidgetModel).where(
            TelemetryWidgetModel.id == widget_id,
            TelemetryWidgetModel.user_id == user_id,
        )
        widget = (await db.execute(stmt)).scalar_one_or_none()
        if widget is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Widget not found",
            )
        if req.name is not None:
            widget.name = req.name
        widget.configuration = req.configuration
        widget.updated_at = now_ms()
        await db.commit()
        await db.refresh(widget)
        return WidgetEntitySchema.model_validate(widget)

    @classmethod
    async def delete_widget(cls, user_id: str, widget_id: str, db: AsyncSession) -> bool:
        stmt = select(TelemetryWidgetModel).where(
            TelemetryWidgetModel.id == widget_id,
            TelemetryWidgetModel.user_id == user_id,
        )
        widget = (await db.execute(stmt)).scalar_one_or_none()
        if widget is None:
            return False
        await db.delete(widget)
        await db.commit()
        return True

    @classmethod
    async def rotate_widget_token(
        cls,
        user_id: str,
        widget_id: str,
        db: AsyncSession,
    ) -> WidgetEntitySchema:
        stmt = select(TelemetryWidgetModel).where(
            TelemetryWidgetModel.id == widget_id,
            TelemetryWidgetModel.user_id == user_id,
        )
        widget = (await db.execute(stmt)).scalar_one_or_none()
        if widget is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Widget not found",
            )
        widget.share_token = secrets.token_urlsafe(32)
        widget.updated_at = now_ms()
        await db.commit()
        await db.refresh(widget)
        log_security_audit(
            "widget_token_rotated",
            user_id=user_id,
            detail={"widget_id": widget_id},
        )
        return WidgetEntitySchema.model_validate(widget)

    @classmethod
    async def get_widget_by_id(
        cls, widget_id: str, db: AsyncSession
    ) -> tuple[WidgetEntitySchema, str] | None:
        widget = await db.get(TelemetryWidgetModel, widget_id)
        if widget is None:
            return None
        return WidgetEntitySchema.model_validate(widget), widget.user_id

    @staticmethod
    def verify_widget_share_token(widget: WidgetEntitySchema, provided_token: str | None) -> bool:
        """Validate ?token= against widget.share_token when set; backward-compatible when None."""
        if not widget.share_token:
            return True
        if not provided_token:
            return False
        return hmac.compare_digest(provided_token, widget.share_token)

    @classmethod
    async def register_subscriber(
        cls,
        user_id: str,
        websocket: WebSocket,
        response_mode: str = "json",
        is_widget: bool = False,
    ) -> bool:
        async with cls._get_lock():
            subscribers = cls._subscribers.get(user_id, set())
            quota = (
                cls.MAX_WIDGET_SUBSCRIBERS_PER_USER if is_widget else cls.MAX_SUBSCRIBERS_PER_USER
            )
            same_bucket_count = sum(1 for (_, _, w) in subscribers if w == is_widget)
            if same_bucket_count >= quota:
                return False
            if user_id not in cls._subscribers:
                cls._subscribers[user_id] = set()
            cls._subscribers[user_id].add((websocket, response_mode, is_widget))
            return True

    @classmethod
    async def unregister_subscriber(cls, user_id: str, websocket: WebSocket) -> None:
        async with cls._get_lock():
            if user_id in cls._subscribers:
                cls._subscribers[user_id] = {
                    (ws, mode, is_widget)
                    for (ws, mode, is_widget) in cls._subscribers[user_id]
                    if ws != websocket
                }
                if not cls._subscribers[user_id]:
                    del cls._subscribers[user_id]

    @classmethod
    async def register_v2_subscriber(
        cls,
        user_id: str,
        websocket: WebSocket,
        types: set[str],
        is_widget: bool = False,
    ) -> bool:
        async with cls._get_lock():
            user_subs = cls._v2_subscribers.get(user_id, {})
            quota = (
                cls.MAX_WIDGET_SUBSCRIBERS_PER_USER if is_widget else cls.MAX_SUBSCRIBERS_PER_USER
            )
            same_bucket_count = sum(1 for (_, w) in user_subs.values() if w == is_widget)
            if same_bucket_count >= quota:
                return False
            if user_id not in cls._v2_subscribers:
                cls._v2_subscribers[user_id] = {}
            cls._v2_subscribers[user_id][websocket] = (frozenset(types), is_widget)
            return True

    @classmethod
    async def unregister_v2_subscriber(cls, user_id: str, websocket: WebSocket) -> None:
        async with cls._get_lock():
            if user_id in cls._v2_subscribers:
                cls._v2_subscribers[user_id].pop(websocket, None)
                if not cls._v2_subscribers[user_id]:
                    del cls._v2_subscribers[user_id]

    @classmethod
    async def broadcast_sample(cls, user_id: str, sample: HeartRateSample) -> None:
        async with cls._get_lock():
            subscribers = [(ws, mode) for (ws, mode, _) in cls._subscribers.get(user_id, set())]
        if not subscribers:
            return

        plain_text = str(sample.data.heart_rate)
        json_text = json.dumps(
            {
                "measured_at": sample.measured_at,
                "data": {"heart_rate": sample.data.heart_rate},
            }
        )

        async def _send_one(ws: WebSocket, mode: str) -> WebSocket | None:
            try:
                text_frame = plain_text if mode == "text_plain_only_heart_rate" else json_text
                await asyncio.wait_for(ws.send_text(text_frame), timeout=2.0)
                return None
            except (
                TimeoutError,
                WebSocketDisconnect,
                RuntimeError,
                ConnectionResetError,
                OSError,
            ):
                return ws

        results = await asyncio.gather(*(_send_one(ws, mode) for ws, mode in subscribers))
        for dead_ws in results:
            if dead_ws is not None:
                await cls.unregister_subscriber(user_id, dead_ws)

    @classmethod
    async def broadcast_v2_event(
        cls,
        user_id: str,
        event_type: str,
        timestamp_ms: int,
        payload_key: str,
        payload_value: dict[str, Any],
    ) -> None:
        async with cls._get_lock():
            user_subs = list(cls._v2_subscribers.get(user_id, {}).items())
        targets = [ws for ws, (subscribed_types, _) in user_subs if event_type in subscribed_types]
        if not targets:
            return

        serialized = json.dumps(
            {
                "type": event_type,
                "timestamp": _ms_to_iso8601(timestamp_ms),
                payload_key: payload_value,
            }
        )

        async def _send_one(ws: WebSocket) -> WebSocket | None:
            try:
                await asyncio.wait_for(ws.send_text(serialized), timeout=2.0)
                return None
            except (
                TimeoutError,
                WebSocketDisconnect,
                RuntimeError,
                ConnectionResetError,
                OSError,
            ):
                return ws

        results = await asyncio.gather(*(_send_one(ws) for ws in targets))
        for dead_ws in results:
            if dead_ws is not None:
                await cls.unregister_v2_subscriber(user_id, dead_ws)

    @classmethod
    async def start_session_bridge(
        cls,
        user_id: str,
        raw_session_id: str,
    ) -> SessionBridgeStatusResponse:
        session_id = extract_session_id(raw_session_id)
        if not session_id or not SESSION_ID_RE.match(session_id):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid session ID (allowed: 1-64 alphanumeric, '_' or '-' characters)",
            )

        await cls.stop_session_bridge(user_id)

        state = SessionBridgeStatusResponse(
            active=True,
            session_id=session_id,
            status="connecting",
            last_bpm=None,
            last_received_at=None,
            error=None,
        )
        cls._bridge_states[user_id] = state
        task = asyncio.create_task(cls._run_session_bridge_loop(user_id, session_id))
        cls._bridge_tasks[user_id] = task
        return state

    @classmethod
    async def stop_session_bridge(cls, user_id: str) -> SessionBridgeStatusResponse:
        existing = cls._bridge_tasks.pop(user_id, None)
        if existing is not None and not existing.done():
            existing.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await existing

        state = SessionBridgeStatusResponse(
            active=False,
            session_id=None,
            status="disconnected",
            last_bpm=None,
            last_received_at=None,
            error=None,
        )
        cls._bridge_states[user_id] = state
        return state

    @classmethod
    def get_session_bridge_status(cls, user_id: str) -> SessionBridgeStatusResponse:
        return cls._bridge_states.get(
            user_id,
            SessionBridgeStatusResponse(
                active=False,
                session_id=None,
                status="disconnected",
            ),
        )

    @classmethod
    async def _ingest_bridge_bpm(cls, user_id: str, bpm: int) -> None:
        ts = now_ms()
        current = cls._bridge_states.get(user_id)
        if current is not None and current.active:
            cls._bridge_states[user_id] = SessionBridgeStatusResponse(
                active=True,
                session_id=current.session_id,
                status="connected",
                last_bpm=bpm,
                last_received_at=ts,
                error=None,
            )

        if not get_settings().database_url.startswith("sqlite"):
            with contextlib.suppress(Exception):
                factory = get_session_factory()
                async with factory() as session:
                    await cls.record_telemetry(
                        user_id=user_id,
                        heart_rate=bpm,
                        battery_percent=None,
                        measured_at=ts,
                        db=session,
                    )
                    return

        await cls.record_telemetry(
            user_id=user_id,
            heart_rate=bpm,
            battery_percent=None,
            measured_at=ts,
            db=None,
        )

    @classmethod
    async def shutdown_all_bridges(cls) -> None:
        """Cancel all active background session bridge and WS fanout tasks cleanly on shutdown."""
        user_ids = list(cls._bridge_tasks.keys())
        for user_id in user_ids:
            await cls.stop_session_bridge(user_id)
        if cls._fanout_worker is not None and not cls._fanout_worker.done():
            cls._fanout_worker.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await cls._fanout_worker
        cls._fanout_worker = None
        cls._fanout_queue = None
        cls._fanout_loop = None

    @classmethod
    async def _run_sse_fallback_once(
        cls,
        user_id: str,
        session_id: str,
        max_duration_sec: float = 30.0,
    ) -> None:
        """Fallback SSE listener used only while primary WebSocket is unavailable."""
        relay_host = _get_relay_bridge_host()
        if not relay_host:
            return
        sse_url = f"https://{relay_host}/api/device/{session_id}/heartbeat"
        deadline = asyncio.get_running_loop().time() + max_duration_sec
        try:
            async with (
                httpx.AsyncClient(timeout=httpx.Timeout(10.0, read=max_duration_sec)) as client,
                client.stream("GET", sse_url) as response,
            ):
                if response.status_code != 200:
                    return
                async for line in response.aiter_lines():
                    state = cls._bridge_states.get(user_id)
                    if state is None or not state.active:
                        return
                    if asyncio.get_running_loop().time() >= deadline:
                        return
                    if not line.startswith("data:"):
                        continue
                    payload_str = line.removeprefix("data:").strip()
                    bpm = parse_session_bridge_frame(payload_str)
                    if bpm is not None:
                        await cls._ingest_bridge_bpm(user_id, bpm)
        except asyncio.CancelledError:
            raise
        except Exception:
            return

    @classmethod
    async def _run_session_bridge_loop(
        cls,
        user_id: str,
        session_id: str,
    ) -> None:
        relay_host = _get_relay_bridge_host()
        if not relay_host:
            cur = cls._bridge_states.get(user_id)
            if cur and cur.active:
                cls._bridge_states[user_id] = SessionBridgeStatusResponse(
                    active=False,
                    session_id=session_id,
                    status="error",
                    last_bpm=cur.last_bpm,
                    last_received_at=cur.last_received_at,
                    error="Relay bridge host is not configured on the server",
                )
            return

        try:
            while True:
                state = cls._bridge_states.get(user_id)
                if state is None or not state.active:
                    break

                relay_key = _get_relay_bridge_key()
                query_suffix = f"?token={relay_key}" if relay_key else ""
                ws_url = f"wss://{relay_host}/ws/{session_id}{query_suffix}"
                try:
                    async with websockets.connect(
                        ws_url,
                        origin=Origin(f"https://{relay_host}"),
                        ping_interval=20,
                        ping_timeout=20,
                    ) as ws:
                        await ws.send(
                            json.dumps(
                                {
                                    "topic": f"hr:{session_id}",
                                    "event": "phx_join",
                                    "payload": {},
                                    "ref": 0,
                                }
                            )
                        )
                        cur = cls._bridge_states.get(user_id)
                        if cur and cur.active:
                            cls._bridge_states[user_id] = SessionBridgeStatusResponse(
                                active=True,
                                session_id=session_id,
                                status="connected",
                                last_bpm=cur.last_bpm,
                                last_received_at=cur.last_received_at,
                                error=None,
                            )

                        async def _keepalive() -> None:
                            while True:
                                await asyncio.sleep(10.0)
                                await ws.send(
                                    json.dumps(
                                        {
                                            "topic": "phoenix",
                                            "event": "heartbeat",
                                            "payload": {},
                                            "ref": 0,
                                        }
                                    )
                                )
                                await ws.send(
                                    json.dumps(
                                        {
                                            "event": "ping",
                                            "payload": {"timestamp": now_ms()},
                                        }
                                    )
                                )

                        hb_task = asyncio.create_task(_keepalive())
                        try:
                            async for message in ws:
                                msg_str = (
                                    message.decode("utf-8", errors="ignore")
                                    if isinstance(message, bytes)
                                    else message
                                )
                                bpm = parse_session_bridge_frame(msg_str)
                                if bpm is not None:
                                    await cls._ingest_bridge_bpm(user_id, bpm)
                        finally:
                            hb_task.cancel()
                            with contextlib.suppress(asyncio.CancelledError):
                                await hb_task
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    cur = cls._bridge_states.get(user_id)
                    if cur and cur.active:
                        cls._bridge_states[user_id] = SessionBridgeStatusResponse(
                            active=True,
                            session_id=session_id,
                            status="reconnecting",
                            last_bpm=cur.last_bpm,
                            last_received_at=cur.last_received_at,
                            error=f"Relay connection failed ({type(exc).__name__}); retrying",
                        )
                    # Only fall back to SSE when primary WebSocket is down (no 2x duplicate writes)
                    await cls._run_sse_fallback_once(user_id, session_id, max_duration_sec=15.0)
                    await asyncio.sleep(3.0)
        except asyncio.CancelledError:
            return
