from sqlalchemy import BigInteger, Boolean, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from src.core.database import Base, JSONVariant
from src.core.security import now_ms


class CategoryModel(Base):
    """User category (tags chip group, numeric counter, or duration habit)."""

    __tablename__ = "categories"
    __table_args__ = (Index("ix_categories_user_synced", "user_id", "synced_at"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    type: Mapped[str] = mapped_column(String(32), default="tags", nullable=False)
    unit: Mapped[str | None] = mapped_column(String(64), nullable=True)
    goal_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    goal_period: Mapped[str | None] = mapped_column(String(16), nullable=True)
    sort_order: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Client-side edit time, used for Last-Write-Wins conflict resolution
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    # Server-side write time, used as the delta-pull cursor (`?since=`)
    synced_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class CustomTagModel(Base):
    """Custom tag belonging to a user's category."""

    __tablename__ = "custom_tags"
    __table_args__ = (
        Index("ix_custom_tags_user_synced", "user_id", "synced_at"),
        Index("ix_custom_tags_user_category", "user_id", "category_id"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    category_id: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    synced_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class CustomPaletteModel(Base):
    """Custom 5-color mood palette created by the user."""

    __tablename__ = "custom_palettes"
    __table_args__ = (Index("ix_custom_palettes_user_synced", "user_id", "synced_at"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    colors: Mapped[list[int]] = mapped_column(JSONVariant, nullable=False)
    is_custom: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    synced_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


def _default_reminder_days() -> list[int]:
    return [1, 2, 3, 4, 5, 6, 7]


class ReminderModel(Base):
    """User-configured daily notification reminder."""

    __tablename__ = "reminders"
    __table_args__ = (Index("ix_reminders_user_synced", "user_id", "synced_at"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    hour: Mapped[int] = mapped_column(Integer, nullable=False)
    minute: Mapped[int] = mapped_column(Integer, nullable=False)
    message: Mapped[str] = mapped_column(Text, default="How was your day today?", nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    days: Mapped[list[int]] = mapped_column(
        JSONVariant, default=_default_reminder_days, nullable=False
    )
    skip_if_logged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    synced_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
