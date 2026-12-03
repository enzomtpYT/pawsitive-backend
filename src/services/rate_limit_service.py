from collections.abc import Callable, Coroutine
from typing import Any

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.database import get_db
from src.core.security import now_ms
from src.models.heart_rate import RateLimitEventModel


def get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


class RateLimitService:
    """PostgreSQL/SQLite-backed sliding-window rate limiter (zero Redis required)."""

    @staticmethod
    async def check_window_count(
        db: AsyncSession,
        bucket: str,
        key: str,
        window_seconds: int,
    ) -> int:
        bucket_key = f"{bucket}:{key}"[:160]
        cutoff = now_ms() - (window_seconds * 1000)
        stmt = (
            select(func.count())
            .select_from(RateLimitEventModel)
            .where(
                RateLimitEventModel.bucket_key == bucket_key,
                RateLimitEventModel.occurred_at_ms >= cutoff,
            )
        )
        return int((await db.execute(stmt)).scalar_one() or 0)

    @staticmethod
    async def record_event(
        db: AsyncSession,
        bucket: str,
        key: str,
    ) -> None:
        bucket_key = f"{bucket}:{key}"[:160]
        db.add(RateLimitEventModel(bucket_key=bucket_key, occurred_at_ms=now_ms()))
        await db.commit()

    @staticmethod
    async def enforce(
        db: AsyncSession,
        bucket: str,
        key: str,
        limit: int,
        window_seconds: int = 60,
        detail: str = "Rate limit exceeded. Please slow down.",
    ) -> None:
        count = await RateLimitService.check_window_count(db, bucket, key, window_seconds)
        if count >= limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=detail,
                headers={"Retry-After": str(window_seconds)},
            )
        await RateLimitService.record_event(db, bucket, key)


def rate_limit_ip(
    bucket: str,
    limit: int,
    window_seconds: int = 60,
) -> Callable[[Request, AsyncSession], Coroutine[Any, Any, None]]:
    """FastAPI dependency enforcing a DB-backed sliding-window rate limit per client IP."""

    async def _dependency(
        request: Request,
        db: AsyncSession = Depends(get_db),
    ) -> None:
        await RateLimitService.enforce(
            db=db,
            bucket=bucket,
            key=get_client_ip(request),
            limit=limit,
            window_seconds=window_seconds,
        )

    return _dependency
