import uuid
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from src.core.database import Base, JSONVariant
from src.core.security import now_ms


class DayEntryModel(Base):
    """Daily mood, emotions, tags, habits, notes, and photo references."""

    __tablename__ = "day_entries"
    __table_args__ = (
        Index("ix_day_entries_user_synced", "user_id", "synced_at"),
        Index(
            "ix_day_entries_user_active",
            "user_id",
            postgresql_where=text("is_deleted = false"),
            sqlite_where=text("is_deleted = 0"),
        ),
        # One calendar day per user, mirroring the mobile app's UNIQUE(date) constraint
        UniqueConstraint("user_id", "date", name="uq_day_entries_user_date"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    date: Mapped[str] = mapped_column(String(16), nullable=False)  # YYYY-MM-DD
    score: Mapped[int] = mapped_column(Integer, nullable=False)  # 1..5
    scores: Mapped[list[int]] = mapped_column(JSONVariant, default=list, nullable=False)
    score_timestamps: Mapped[list[int]] = mapped_column(JSONVariant, default=list, nullable=False)
    palette_id: Mapped[str] = mapped_column(String(64), default="classic", nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    tags: Mapped[list[str]] = mapped_column(JSONVariant, default=list, nullable=False)
    emotions: Mapped[list[str]] = mapped_column(JSONVariant, default=list, nullable=False)
    habits: Mapped[dict[str, float]] = mapped_column(JSONVariant, default=dict, nullable=False)
    images: Mapped[list[str]] = mapped_column(JSONVariant, default=list, nullable=False)
    audio_notes: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONVariant, default=list, nullable=False
    )
    health_metrics: Mapped[dict[str, Any]] = mapped_column(
        JSONVariant, default=dict, nullable=False
    )
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    # Client-side edit time, used for Last-Write-Wins conflict resolution
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    # Server-side write time, used as the delta-pull cursor (`?since=`)
    synced_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # E2EE: when True, every journal field above is a server-side placeholder and the
    # real content lives (client-encrypted, server-opaque) in `payload`.
    is_encrypted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    payload: Mapped[str | None] = mapped_column(Text, nullable=True)


class EntryPhotoModel(Base):
    """Metadata and storage pointer for user-uploaded entry photos."""

    __tablename__ = "entry_photos"
    __table_args__ = (
        Index("ix_entry_photos_user_sha256", "user_id", "sha256"),
        Index("ix_entry_photos_user_entry", "user_id", "entry_id"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    entry_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    storage_backend: Mapped[str] = mapped_column(String(16), nullable=False)  # "local" or "s3"
    storage_key: Mapped[str] = mapped_column(String(512), nullable=False)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class EntryAudioModel(Base):
    """Metadata and storage pointer for user-uploaded voice/audio journal memos."""

    __tablename__ = "entry_audio"
    __table_args__ = (
        Index("ix_entry_audio_user_sha256", "user_id", "sha256"),
        Index("ix_entry_audio_user_entry", "user_id", "entry_id"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    entry_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    storage_backend: Mapped[str] = mapped_column(String(16), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(512), nullable=False)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
