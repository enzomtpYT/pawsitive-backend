import uuid
from typing import Any

from sqlalchemy import BigInteger, Boolean, Float, ForeignKey, Index, Integer, String, text
from sqlalchemy.orm import Mapped, mapped_column

from src.core.database import Base, JSONVariant
from src.core.security import now_ms

DEFAULT_WIDGET_META_ID = "bf6bdf21-10a7-4a28-97ec-a239e6c77f8b"


class HeartRateSampleModel(Base):
    """Persisted heart-rate and device battery sample for real-time telemetry and history."""

    __tablename__ = "heart_rate_samples"
    __table_args__ = (
        Index("ix_heart_rate_samples_user_measured", "user_id", "measured_at"),
        Index(
            "ix_heart_rate_samples_user_bpm_measured",
            "user_id",
            "measured_at",
            postgresql_where=text("bpm > 0"),
            sqlite_where=text("bpm > 0"),
        ),
        Index(
            "ix_heart_rate_samples_user_battery_measured",
            "user_id",
            "measured_at",
            postgresql_where=text("battery_percent IS NOT NULL"),
            sqlite_where=text("battery_percent IS NOT NULL"),
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    bpm: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    battery_percent: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rr_intervals_ms: Mapped[list[float] | None] = mapped_column(JSONVariant, nullable=True)
    hrv_rmssd: Mapped[float | None] = mapped_column(Float, nullable=True)
    measured_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)


class HeartRateDailyRollupModel(Base):
    """Pre-aggregated per-day UTC heart-rate statistics for fast multi-year history queries."""

    __tablename__ = "heart_rate_daily_rollups"
    __table_args__ = (Index("ix_hr_daily_rollups_user_date", "user_id", "date"),)

    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    date: Mapped[str] = mapped_column(String(16), primary_key=True)
    min_bpm: Mapped[int] = mapped_column(Integer, nullable=False)
    max_bpm: Mapped[int] = mapped_column(Integer, nullable=False)
    sum_bpm: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False)
    resting_bpm: Mapped[int] = mapped_column(Integer, nullable=False)
    zone_resting_min: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    zone_light_min: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    zone_cardio_min: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    zone_peak_min: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    hrv_sum: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    hrv_sample_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    avg_hrv_rmssd: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_measured_at: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)


class TelemetryWidgetModel(Base):
    """Persisted broadcast overlay widget configuration for live biometric streaming."""

    __tablename__ = "telemetry_widgets"
    __table_args__ = (Index("ix_telemetry_widgets_user_id", "user_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    meta_id: Mapped[str] = mapped_column(String(64), default=DEFAULT_WIDGET_META_ID, nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    configuration: Mapped[dict[str, Any]] = mapped_column(JSONVariant, default=dict, nullable=False)
    share_token: Mapped[str | None] = mapped_column(String(128), nullable=True)
    premium: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)


class WatchPairCodeModel(Base):
    """DB-backed short-lived RFC 8628 Wear OS pairing code bound to a device_secret."""

    __tablename__ = "watch_pair_codes"
    __table_args__ = (Index("ix_watch_pair_codes_expires_at", "expires_at"),)

    code: Mapped[str] = mapped_column(String(16), primary_key=True)
    device_secret: Mapped[str] = mapped_column(String(128), nullable=False)
    access_token: Mapped[str | None] = mapped_column(String(256), nullable=True)
    server_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)


class IngestionPauseModel(Base):
    """DB-backed active telemetry ingestion pause window per user."""

    __tablename__ = "ingestion_pauses"
    __table_args__ = (Index("ix_ingestion_pauses_ends_at", "ends_at_ms"),)

    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    pause_id: Mapped[str] = mapped_column(String(64), nullable=False)
    started_at_ms: Mapped[int] = mapped_column(BigInteger, nullable=False)
    ends_at_ms: Mapped[int] = mapped_column(BigInteger, nullable=False)


class RateLimitEventModel(Base):
    """DB-backed sliding-window rate-limit log (zero Redis required)."""

    __tablename__ = "rate_limit_events"
    __table_args__ = (
        Index("ix_rate_limit_events_bucket_time", "bucket_key", "occurred_at_ms"),
        Index("ix_rate_limit_events_time", "occurred_at_ms"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    bucket_key: Mapped[str] = mapped_column(String(160), nullable=False)
    occurred_at_ms: Mapped[int] = mapped_column(BigInteger, nullable=False)
