import asyncio
import contextlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any, ClassVar
from urllib.parse import parse_qs, urlparse

import httpx
import websockets
from fastapi import HTTPException, WebSocket, status
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.websockets import WebSocketDisconnect
from websockets.typing import Origin

from src.core.config import get_settings
from src.core.database import get_session_factory
from src.core.security import now_ms
from src.models.heart_rate import HeartRateSampleModel, TelemetryWidgetModel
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
    SessionBridgeStatusResponse,
    WidgetCreateRequest,
    WidgetEntitySchema,
    WidgetUpdateRequest,
)

_DEFAULT_RELAY_HOST = "app.hyperate.io"


def _get_default_viewer_key() -> str:
    import os

    settings = get_settings()
    if getattr(settings, "hyperate_key", None):
        return settings.hyperate_key
    return getattr(settings, "hyperate_key", "") or os.getenv("HYPERATE_KEY", "")


def extract_session_id(raw_input: str) -> str:
    cleaned = raw_input.strip()
    if cleaned.lower().startswith("session id:"):
        cleaned = cleaned.split(":", 1)[1].strip()
    if "://" in cleaned or "/" in cleaned or "?" in cleaned:
        parsed = urlparse(cleaned if "://" in cleaned else f"https://{cleaned}")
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


class HeartRateService:
    """In-memory telemetry broadcast hub, DB persistence, widget manager, and cache."""

    MAX_SUBSCRIBERS_PER_USER: ClassVar[int] = 15

    _latest_samples: ClassVar[dict[str, HeartRateSample]] = {}
    _latest_battery: ClassVar[dict[str, BatteryLevelSample]] = {}
    _ingestion_pauses: ClassVar[dict[str, tuple[int, IngestionPausePayload]]] = {}
    _subscribers: ClassVar[dict[str, set[tuple[WebSocket, str]]]] = {}
    _v2_subscribers: ClassVar[dict[str, dict[WebSocket, frozenset[str]]]] = {}
    _bridge_tasks: ClassVar[dict[str, asyncio.Task[None]]] = {}
    _bridge_states: ClassVar[dict[str, SessionBridgeStatusResponse]] = {}
    _lock: ClassVar[asyncio.Lock | None] = None

    @classmethod
    def _get_lock(cls) -> asyncio.Lock:
        if cls._lock is None:
            cls._lock = asyncio.Lock()
        return cls._lock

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
        cls, user_id: str, duration_seconds: int
    ) -> IngestionPausePayload:
        start_ms = now_ms()
        end_ms = start_ms + (duration_seconds * 1000)
        pause = IngestionPausePayload(
            id=str(uuid.uuid4()),
            started_at=_ms_to_iso8601(start_ms),
            ends_at=_ms_to_iso8601(end_ms),
        )
        cls._ingestion_pauses[user_id] = (end_ms, pause)
        await cls.broadcast_v2_event(
            user_id=user_id,
            event_type="ingestion_pause",
            timestamp_ms=start_ms,
            payload_key="ingestionPause",
            payload_value=pause.model_dump(),
        )
        return pause

    @classmethod
    async def clear_ingestion_pause(cls, user_id: str) -> None:
        cls._ingestion_pauses.pop(user_id, None)
        await cls.broadcast_v2_event(
            user_id=user_id,
            event_type="ingestion_pause",
            timestamp_ms=now_ms(),
            payload_key="ingestionPause",
            payload_value={"paused": False, "ends_at": None, "cleared": True},
        )

    @classmethod
    async def record_telemetry(
        cls,
        user_id: str,
        heart_rate: int | None,
        battery_percent: int | None,
        measured_at: int,
        db: AsyncSession | None = None,
    ) -> HeartRateSample | None:
        if cls.get_active_pause(user_id) is not None:
            return None

        valid_hr = heart_rate if (heart_rate is not None and heart_rate > 0) else None
        valid_bat = (
            battery_percent
            if (battery_percent is not None and 0 <= battery_percent <= 100)
            else None
        )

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
                measured_at=measured_at,
            )
            db.add(db_sample)
            await db.commit()

        if sample is not None and valid_hr is not None:
            await cls.broadcast_sample(user_id, sample)
            await cls.broadcast_v2_event(
                user_id=user_id,
                event_type="heart_rate",
                timestamp_ms=measured_at,
                payload_key="heartRate",
                payload_value={"bpm": valid_hr},
            )

        if valid_bat is not None:
            await cls.broadcast_v2_event(
                user_id=user_id,
                event_type="battery_level",
                timestamp_ms=measured_at,
                payload_key="batteryLevel",
                payload_value={"percent": valid_bat},
            )

        return sample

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
        stmt = (
            select(HeartRateSampleModel)
            .where(
                HeartRateSampleModel.user_id == user_id,
                HeartRateSampleModel.bpm > 0,
                HeartRateSampleModel.measured_at >= cutoff_ms,
            )
            .order_by(HeartRateSampleModel.measured_at.asc())
        )
        rows = (await db.execute(stmt)).scalars().all()
        if not rows:
            return HeartRateStatisticsResponse(
                maximum_beats_per_minute=0,
                minimum_beats_per_minute=0,
                average_beats_per_minute=0,
                streamed_duration_in_seconds=0,
                calories_burned_in_kcal=0,
            )

        bpms = [r.bpm for r in rows]
        max_bpm = max(bpms)
        min_bpm = min(bpms)
        avg_bpm = round(sum(bpms) / len(bpms))

        # Estimate active streaming duration by summing contiguous intervals (<= 60s gap)
        duration_ms = 0
        for i in range(1, len(rows)):
            delta = rows[i].measured_at - rows[i - 1].measured_at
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
    async def get_daily_history(
        cls, user_id: str, days: int | None, db: AsyncSession
    ) -> DailyHeartRateHistoryResponse:
        stmt = select(HeartRateSampleModel.measured_at, HeartRateSampleModel.bpm).where(
            HeartRateSampleModel.user_id == user_id,
            HeartRateSampleModel.bpm > 0,
        )
        if days is not None:
            cutoff_ms = now_ms() - (days * 24 * 3600 * 1000)
            stmt = stmt.where(HeartRateSampleModel.measured_at >= cutoff_ms)
        stmt = stmt.order_by(HeartRateSampleModel.measured_at.asc())

        rows = (await db.execute(stmt)).all()
        if not rows:
            return DailyHeartRateHistoryResponse(days=[])

        grouped: dict[str, list[tuple[int, int]]] = {}
        for measured_at, bpm in rows:
            date_key = datetime.fromtimestamp(measured_at / 1000.0, tz=UTC).strftime("%Y-%m-%d")
            grouped.setdefault(date_key, []).append((measured_at, bpm))

        daily_points: list[DailyHeartRatePoint] = []
        for date_key in sorted(grouped.keys()):
            samples = grouped[date_key]
            bpms = [bpm for _, bpm in samples]
            sorted_bpms = sorted(bpms)
            p10_idx = max(0, min(len(sorted_bpms) - 1, int(len(sorted_bpms) * 0.10)))
            resting_bpm = sorted_bpms[p10_idx]

            zone_ms = {"resting": 0, "light": 0, "cardio": 0, "peak": 0}
            for idx, (ts_ms, bpm) in enumerate(samples):
                if idx == 0:
                    delta_ms = 1000
                else:
                    raw_delta = ts_ms - samples[idx - 1][0]
                    delta_ms = raw_delta if 0 < raw_delta <= 60_000 else 1000

                if bpm < 95:
                    zone_ms["resting"] += delta_ms
                elif bpm < 120:
                    zone_ms["light"] += delta_ms
                elif bpm < 145:
                    zone_ms["cardio"] += delta_ms
                else:
                    zone_ms["peak"] += delta_ms

            daily_points.append(
                DailyHeartRatePoint(
                    date=date_key,
                    min_bpm=sorted_bpms[0],
                    avg_bpm=round(sum(bpms) / len(bpms), 1),
                    max_bpm=sorted_bpms[-1],
                    resting_bpm=resting_bpm,
                    sample_count=len(bpms),
                    zone_resting_min=round(zone_ms["resting"] / 60_000.0, 1),
                    zone_light_min=round(zone_ms["light"] / 60_000.0, 1),
                    zone_cardio_min=round(zone_ms["cardio"] / 60_000.0, 1),
                    zone_peak_min=round(zone_ms["peak"] / 60_000.0, 1),
                )
            )

        return DailyHeartRateHistoryResponse(days=daily_points)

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
    async def get_widget_by_id(
        cls, widget_id: str, db: AsyncSession
    ) -> tuple[WidgetEntitySchema, str] | None:
        widget = await db.get(TelemetryWidgetModel, widget_id)
        if widget is None:
            return None
        return WidgetEntitySchema.model_validate(widget), widget.user_id

    @classmethod
    async def register_subscriber(
        cls, user_id: str, websocket: WebSocket, response_mode: str = "json"
    ) -> bool:
        async with cls._get_lock():
            subscribers = cls._subscribers.get(user_id, set())
            if len(subscribers) >= cls.MAX_SUBSCRIBERS_PER_USER:
                return False
            if user_id not in cls._subscribers:
                cls._subscribers[user_id] = set()
            cls._subscribers[user_id].add((websocket, response_mode))
            return True

    @classmethod
    async def unregister_subscriber(cls, user_id: str, websocket: WebSocket) -> None:
        async with cls._get_lock():
            if user_id in cls._subscribers:
                cls._subscribers[user_id] = {
                    (ws, mode) for (ws, mode) in cls._subscribers[user_id] if ws != websocket
                }
                if not cls._subscribers[user_id]:
                    del cls._subscribers[user_id]

    @classmethod
    async def register_v2_subscriber(
        cls, user_id: str, websocket: WebSocket, types: set[str]
    ) -> bool:
        async with cls._get_lock():
            user_subs = cls._v2_subscribers.get(user_id, {})
            if len(user_subs) >= cls.MAX_SUBSCRIBERS_PER_USER:
                return False
            if user_id not in cls._v2_subscribers:
                cls._v2_subscribers[user_id] = {}
            cls._v2_subscribers[user_id][websocket] = frozenset(types)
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
            subscribers = list(cls._subscribers.get(user_id, set()))

        for ws, mode in subscribers:
            try:
                if mode == "text_plain_only_heart_rate":
                    await ws.send_text(str(sample.data.heart_rate))
                else:
                    payload: dict[str, Any] = {
                        "measured_at": sample.measured_at,
                        "data": {"heart_rate": sample.data.heart_rate},
                    }
                    await ws.send_json(payload)
            except (WebSocketDisconnect, RuntimeError, ConnectionResetError, OSError):
                await cls.unregister_subscriber(user_id, ws)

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

        envelope: dict[str, Any] = {
            "type": event_type,
            "timestamp": _ms_to_iso8601(timestamp_ms),
            payload_key: payload_value,
        }
        for ws, subscribed_types in user_subs:
            if event_type not in subscribed_types:
                continue
            try:
                await ws.send_json(envelope)
            except (WebSocketDisconnect, RuntimeError, ConnectionResetError, OSError):
                await cls.unregister_v2_subscriber(user_id, ws)

    @classmethod
    async def start_session_bridge(
        cls,
        user_id: str,
        raw_session_id: str,
    ) -> SessionBridgeStatusResponse:
        session_id = extract_session_id(raw_session_id)
        if not session_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid session ID",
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
    async def _run_sse_fallback_listener(
        cls,
        user_id: str,
        session_id: str,
    ) -> None:
        sse_url = f"https://{_DEFAULT_RELAY_HOST}/api/device/{session_id}/heartbeat"
        while cls._bridge_states.get(
            user_id, SessionBridgeStatusResponse(active=False, status="disconnected")
        ).active:
            try:
                async with (
                    httpx.AsyncClient(timeout=httpx.Timeout(10.0, read=60.0)) as client,
                    client.stream("GET", sse_url) as response,
                ):
                    if response.status_code != 200:
                        await asyncio.sleep(5.0)
                        continue
                    async for line in response.aiter_lines():
                        if not line.startswith("data:"):
                            continue
                        payload_str = line.removeprefix("data:").strip()
                        bpm = parse_session_bridge_frame(payload_str)
                        if bpm is not None:
                            await cls._ingest_bridge_bpm(user_id, bpm)
            except asyncio.CancelledError:
                raise
            except Exception:
                await asyncio.sleep(3.0)

    @classmethod
    async def _run_session_bridge_loop(
        cls,
        user_id: str,
        session_id: str,
    ) -> None:
        sse_task: asyncio.Task[None] = asyncio.create_task(
            cls._run_sse_fallback_listener(user_id, session_id)
        )

        try:
            while True:
                state = cls._bridge_states.get(user_id)
                if state is None or not state.active:
                    break

                ws_url = (
                    f"wss://{_DEFAULT_RELAY_HOST}/ws/{session_id}?token={_get_default_viewer_key()}"
                )
                try:
                    async with websockets.connect(
                        ws_url,
                        origin=Origin(f"https://{_DEFAULT_RELAY_HOST}"),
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
                            error=str(exc)[:120],
                        )
                    await asyncio.sleep(3.0)
        except asyncio.CancelledError:
            return
        finally:
            sse_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await sse_task
