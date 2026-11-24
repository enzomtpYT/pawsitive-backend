"""Optimize time-series, active-entry, and refresh-token indexes

Revision ID: 004_optimize_indexes
Revises: 003_telemetry_widgets_and_battery
Create Date: 2026-11-23 23:40:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "004_optimize_indexes"
down_revision: str | Sequence[str] | None = "003_telemetry_widgets_and_battery"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    existing_tables = set(inspector.get_table_names())

    if "heart_rate_samples" in existing_tables:
        existing_idx = {idx["name"] for idx in inspector.get_indexes("heart_rate_samples")}
        if "ix_heart_rate_samples_user_id" in existing_idx:
            op.drop_index("ix_heart_rate_samples_user_id", table_name="heart_rate_samples")
        if "ix_heart_rate_samples_measured_at" in existing_idx:
            op.drop_index("ix_heart_rate_samples_measured_at", table_name="heart_rate_samples")
        if "ix_heart_rate_samples_user_battery_measured" not in existing_idx:
            op.create_index(
                "ix_heart_rate_samples_user_battery_measured",
                "heart_rate_samples",
                ["user_id", "measured_at"],
                postgresql_where=sa.text("battery_percent IS NOT NULL"),
                sqlite_where=sa.text("battery_percent IS NOT NULL"),
            )

    if "day_entries" in existing_tables:
        existing_idx = {idx["name"] for idx in inspector.get_indexes("day_entries")}
        if "ix_day_entries_user_active" not in existing_idx:
            op.create_index(
                "ix_day_entries_user_active",
                "day_entries",
                ["user_id"],
                postgresql_where=sa.text("is_deleted = false"),
                sqlite_where=sa.text("is_deleted = 0"),
            )

    if "refresh_tokens" in existing_tables:
        existing_idx = {idx["name"] for idx in inspector.get_indexes("refresh_tokens")}
        if "ix_refresh_tokens_expires_at" not in existing_idx:
            op.create_index("ix_refresh_tokens_expires_at", "refresh_tokens", ["expires_at"])


def downgrade() -> None:
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    existing_tables = set(inspector.get_table_names())

    if "refresh_tokens" in existing_tables:
        existing_idx = {idx["name"] for idx in inspector.get_indexes("refresh_tokens")}
        if "ix_refresh_tokens_expires_at" in existing_idx:
            op.drop_index("ix_refresh_tokens_expires_at", table_name="refresh_tokens")

    if "day_entries" in existing_tables:
        existing_idx = {idx["name"] for idx in inspector.get_indexes("day_entries")}
        if "ix_day_entries_user_active" in existing_idx:
            op.drop_index("ix_day_entries_user_active", table_name="day_entries")

    if "heart_rate_samples" in existing_tables:
        existing_idx = {idx["name"] for idx in inspector.get_indexes("heart_rate_samples")}
        if "ix_heart_rate_samples_user_battery_measured" in existing_idx:
            op.drop_index(
                "ix_heart_rate_samples_user_battery_measured",
                table_name="heart_rate_samples",
            )
        if "ix_heart_rate_samples_user_id" not in existing_idx:
            op.create_index(
                "ix_heart_rate_samples_user_id", "heart_rate_samples", ["user_id"]
            )
        if "ix_heart_rate_samples_measured_at" not in existing_idx:
            op.create_index(
                "ix_heart_rate_samples_measured_at", "heart_rate_samples", ["measured_at"]
            )
