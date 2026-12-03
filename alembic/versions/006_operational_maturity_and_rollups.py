"""Add DB-backed pairing/pauses/rate-limits, daily HR rollups, partial BPM index & share_token

Revision ID: 006_operational_maturity_and_rollups
Revises: 005_security_hardening_and_schema_sync
Create Date: 2026-12-03 22:30:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "006_operational_maturity_and_rollups"
down_revision: str | Sequence[str] | None = "005_security_hardening_and_schema_sync"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    existing_tables = set(inspector.get_table_names())

    # 1. Revocable share_token on telemetry_widgets
    if "telemetry_widgets" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("telemetry_widgets")}
        if "share_token" not in cols:
            op.add_column(
                "telemetry_widgets",
                sa.Column("share_token", sa.String(length=128), nullable=True),
            )

    # 2. Partial index on heart_rate_samples (user_id, measured_at) WHERE bpm > 0
    if "heart_rate_samples" in existing_tables:
        existing_idx = {idx["name"] for idx in inspector.get_indexes("heart_rate_samples")}
        if "ix_heart_rate_samples_user_bpm_measured" not in existing_idx:
            op.create_index(
                "ix_heart_rate_samples_user_bpm_measured",
                "heart_rate_samples",
                ["user_id", "measured_at"],
                postgresql_where=sa.text("bpm > 0"),
                sqlite_where=sa.text("bpm > 0"),
            )

    # 3. heart_rate_daily_rollups
    if "heart_rate_daily_rollups" not in existing_tables:
        op.create_table(
            "heart_rate_daily_rollups",
            sa.Column(
                "user_id",
                sa.String(length=64),
                sa.ForeignKey("users.id", ondelete="CASCADE"),
                primary_key=True,
            ),
            sa.Column("date", sa.String(length=16), primary_key=True),
            sa.Column("min_bpm", sa.Integer(), nullable=False),
            sa.Column("max_bpm", sa.Integer(), nullable=False),
            sa.Column("sum_bpm", sa.BigInteger(), nullable=False),
            sa.Column("sample_count", sa.Integer(), nullable=False),
            sa.Column("resting_bpm", sa.Integer(), nullable=False),
            sa.Column("zone_resting_min", sa.Float(), nullable=False, server_default="0"),
            sa.Column("zone_light_min", sa.Float(), nullable=False, server_default="0"),
            sa.Column("zone_cardio_min", sa.Float(), nullable=False, server_default="0"),
            sa.Column("zone_peak_min", sa.Float(), nullable=False, server_default="0"),
            sa.Column("last_measured_at", sa.BigInteger(), nullable=False, server_default="0"),
            sa.Column("updated_at", sa.BigInteger(), nullable=False),
        )
        op.create_index(
            "ix_hr_daily_rollups_user_date",
            "heart_rate_daily_rollups",
            ["user_id", "date"],
        )

    # 4. watch_pair_codes
    if "watch_pair_codes" not in existing_tables:
        op.create_table(
            "watch_pair_codes",
            sa.Column("code", sa.String(length=16), primary_key=True),
            sa.Column("device_secret", sa.String(length=128), nullable=False),
            sa.Column("access_token", sa.String(length=256), nullable=True),
            sa.Column("server_url", sa.String(length=512), nullable=True),
            sa.Column("expires_at", sa.BigInteger(), nullable=False),
            sa.Column("created_at", sa.BigInteger(), nullable=False),
        )
        op.create_index("ix_watch_pair_codes_expires_at", "watch_pair_codes", ["expires_at"])

    # 5. ingestion_pauses
    if "ingestion_pauses" not in existing_tables:
        op.create_table(
            "ingestion_pauses",
            sa.Column(
                "user_id",
                sa.String(length=64),
                sa.ForeignKey("users.id", ondelete="CASCADE"),
                primary_key=True,
            ),
            sa.Column("pause_id", sa.String(length=64), nullable=False),
            sa.Column("started_at_ms", sa.BigInteger(), nullable=False),
            sa.Column("ends_at_ms", sa.BigInteger(), nullable=False),
        )
        op.create_index("ix_ingestion_pauses_ends_at", "ingestion_pauses", ["ends_at_ms"])

    # 6. rate_limit_events
    if "rate_limit_events" not in existing_tables:
        op.create_table(
            "rate_limit_events",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("bucket_key", sa.String(length=160), nullable=False),
            sa.Column("occurred_at_ms", sa.BigInteger(), nullable=False),
        )
        op.create_index(
            "ix_rate_limit_events_bucket_time",
            "rate_limit_events",
            ["bucket_key", "occurred_at_ms"],
        )
        op.create_index(
            "ix_rate_limit_events_time",
            "rate_limit_events",
            ["occurred_at_ms"],
        )


def downgrade() -> None:
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    existing_tables = set(inspector.get_table_names())

    for tbl in (
        "rate_limit_events",
        "ingestion_pauses",
        "watch_pair_codes",
        "heart_rate_daily_rollups",
    ):
        if tbl in existing_tables:
            op.drop_table(tbl)

    if "heart_rate_samples" in existing_tables:
        existing_idx = {idx["name"] for idx in inspector.get_indexes("heart_rate_samples")}
        if "ix_heart_rate_samples_user_bpm_measured" in existing_idx:
            op.drop_index(
                "ix_heart_rate_samples_user_bpm_measured",
                table_name="heart_rate_samples",
            )

    if "telemetry_widgets" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("telemetry_widgets")}
        if "share_token" in cols:
            op.drop_column("telemetry_widgets", "share_token")
