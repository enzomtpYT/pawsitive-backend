import uuid
from typing import Any

from sqlalchemy import BigInteger, Boolean, ForeignKey, Index, Integer, String, text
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
    measured_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)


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
    premium: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
