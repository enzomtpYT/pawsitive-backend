import uuid

from sqlalchemy import BigInteger, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from src.core.database import Base
from src.core.security import now_ms


class HeartRateSampleModel(Base):
    """Persisted heart-rate sample for real-time telemetry and dashboard history."""

    __tablename__ = "heart_rate_samples"
    __table_args__ = (Index("ix_heart_rate_samples_user_measured", "user_id", "measured_at"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    bpm: Mapped[int] = mapped_column(Integer, nullable=False)
    measured_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
