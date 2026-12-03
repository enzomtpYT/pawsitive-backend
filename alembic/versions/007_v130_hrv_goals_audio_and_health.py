"""v1.3.0 additive schema: HRV, habit goals, check-in timestamps, health metrics & audio memos

Revision ID: 007_v130_hrv_goals_audio_and_health
Revises: 006_operational_maturity_and_rollups
Create Date: 2026-12-03 22:45:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "007_v130_hrv_goals_audio_and_health"
down_revision: str | Sequence[str] | None = "006_operational_maturity_and_rollups"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _json_variant() -> sa.JSON:
    return sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    existing_tables = set(inspector.get_table_names())

    # 1. day_entries: additive score_timestamps, audio_notes, health_metrics
    if "day_entries" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("day_entries")}
        if "score_timestamps" not in cols:
            op.add_column(
                "day_entries",
                sa.Column(
                    "score_timestamps",
                    _json_variant(),
                    nullable=False,
                    server_default=sa.text("'[]'"),
                ),
            )
        if "audio_notes" not in cols:
            op.add_column(
                "day_entries",
                sa.Column(
                    "audio_notes",
                    _json_variant(),
                    nullable=False,
                    server_default=sa.text("'[]'"),
                ),
            )
        if "health_metrics" not in cols:
            op.add_column(
                "day_entries",
                sa.Column(
                    "health_metrics",
                    _json_variant(),
                    nullable=False,
                    server_default=sa.text("'{}'"),
                ),
            )

    # 2. categories: additive goal_value & goal_period
    if "categories" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("categories")}
        if "goal_value" not in cols:
            op.add_column("categories", sa.Column("goal_value", sa.Float(), nullable=True))
        if "goal_period" not in cols:
            op.add_column(
                "categories", sa.Column("goal_period", sa.String(length=16), nullable=True)
            )

    # 3. heart_rate_samples: additive rr_intervals_ms & hrv_rmssd
    if "heart_rate_samples" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("heart_rate_samples")}
        if "rr_intervals_ms" not in cols:
            op.add_column(
                "heart_rate_samples",
                sa.Column("rr_intervals_ms", _json_variant(), nullable=True),
            )
        if "hrv_rmssd" not in cols:
            op.add_column("heart_rate_samples", sa.Column("hrv_rmssd", sa.Float(), nullable=True))

    # 4. heart_rate_daily_rollups: additive hrv_sum, hrv_sample_count, avg_hrv_rmssd
    if "heart_rate_daily_rollups" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("heart_rate_daily_rollups")}
        if "hrv_sum" not in cols:
            op.add_column(
                "heart_rate_daily_rollups",
                sa.Column("hrv_sum", sa.Float(), nullable=False, server_default="0"),
            )
        if "hrv_sample_count" not in cols:
            op.add_column(
                "heart_rate_daily_rollups",
                sa.Column("hrv_sample_count", sa.Integer(), nullable=False, server_default="0"),
            )
        if "avg_hrv_rmssd" not in cols:
            op.add_column(
                "heart_rate_daily_rollups",
                sa.Column("avg_hrv_rmssd", sa.Float(), nullable=True),
            )

    # 5. entry_audio table
    if "entry_audio" not in existing_tables:
        op.create_table(
            "entry_audio",
            sa.Column("id", sa.String(length=64), primary_key=True),
            sa.Column(
                "user_id",
                sa.String(length=64),
                sa.ForeignKey("users.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("entry_id", sa.String(length=64), nullable=True),
            sa.Column("sha256", sa.String(length=64), nullable=False),
            sa.Column("storage_backend", sa.String(length=16), nullable=False),
            sa.Column("storage_key", sa.String(length=512), nullable=False),
            sa.Column("original_filename", sa.String(length=255), nullable=False),
            sa.Column("mime_type", sa.String(length=64), nullable=False),
            sa.Column("size_bytes", sa.Integer(), nullable=False),
            sa.Column("duration_ms", sa.Integer(), nullable=True),
            sa.Column("created_at", sa.BigInteger(), nullable=False),
            sa.Column("is_deleted", sa.Boolean(), nullable=False, server_default=sa.false()),
        )
        op.create_index("ix_entry_audio_user_sha256", "entry_audio", ["user_id", "sha256"])
        op.create_index("ix_entry_audio_user_entry", "entry_audio", ["user_id", "entry_id"])


def downgrade() -> None:
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    existing_tables = set(inspector.get_table_names())

    if "entry_audio" in existing_tables:
        op.drop_table("entry_audio")

    if "heart_rate_daily_rollups" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("heart_rate_daily_rollups")}
        for col in ("avg_hrv_rmssd", "hrv_sample_count", "hrv_sum"):
            if col in cols:
                op.drop_column("heart_rate_daily_rollups", col)

    if "heart_rate_samples" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("heart_rate_samples")}
        for col in ("hrv_rmssd", "rr_intervals_ms"):
            if col in cols:
                op.drop_column("heart_rate_samples", col)

    if "categories" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("categories")}
        for col in ("goal_period", "goal_value"):
            if col in cols:
                op.drop_column("categories", col)

    if "day_entries" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("day_entries")}
        for col in ("health_metrics", "audio_notes", "score_timestamps"):
            if col in cols:
                op.drop_column("day_entries", col)
