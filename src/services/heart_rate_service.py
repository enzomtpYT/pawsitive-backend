import asyncio
from typing import Any, ClassVar

from fastapi import WebSocket
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.websockets import WebSocketDisconnect

from src.models.heart_rate import HeartRateSampleModel
from src.schemas.heart_rate import HeartRateData, HeartRateSample


class HeartRateService:
    """In-memory telemetry broadcast hub, DB persistence, and latest-reading cache."""

    MAX_SUBSCRIBERS_PER_USER: ClassVar[int] = 10

    _latest_samples: ClassVar[dict[str, HeartRateSample]] = {}
    _subscribers: ClassVar[dict[str, set[tuple[WebSocket, str]]]] = {}
    _lock: ClassVar[asyncio.Lock | None] = None

    @classmethod
    def _get_lock(cls) -> asyncio.Lock:
        if cls._lock is None:
            cls._lock = asyncio.Lock()
        return cls._lock

    @classmethod
    async def record_sample(
        cls,
        user_id: str,
        heart_rate: int,
        measured_at: int,
        db: AsyncSession | None = None,
    ) -> HeartRateSample | None:
        if heart_rate <= 0:
            return None

        sample = HeartRateSample(
            measured_at=measured_at,
            data=HeartRateData(heart_rate=heart_rate),
        )
        cls._latest_samples[user_id] = sample

        if db is not None:
            db_sample = HeartRateSampleModel(
                user_id=user_id,
                bpm=heart_rate,
                measured_at=measured_at,
            )
            db.add(db_sample)
            await db.commit()

        await cls.broadcast_sample(user_id, sample)
        return sample

    @classmethod
    async def get_latest_sample(
        cls, user_id: str, db: AsyncSession | None = None
    ) -> HeartRateSample | None:
        if user_id in cls._latest_samples:
            return cls._latest_samples[user_id]

        if db is not None:
            stmt = (
                select(HeartRateSampleModel)
                .where(HeartRateSampleModel.user_id == user_id)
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
