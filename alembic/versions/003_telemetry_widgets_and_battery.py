"""Add telemetry_widgets table and heart_rate_samples battery_percent column

Revision ID: 003_telemetry_widgets_and_battery
Revises: 002_e2ee_vault
Create Date: 2026-10-21 22:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "003_telemetry_widgets_and_battery"
down_revision: str | Sequence[str] | None = "002_e2ee_vault"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. heart_rate_samples: battery_percent
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    existing_tables = inspector.get_table_names()

    if "heart_rate_samples" in existing_tables:
        columns = [c["name"] for c in inspector.get_columns("heart_rate_samples")]
        if "battery_percent" not in columns:
            op.add_column(
                "heart_rate_samples",
                sa.Column("battery_percent", sa.Integer(), nullable=True),
            )

    # 2. telemetry_widgets
    if "telemetry_widgets" not in existing_tables:
        op.create_table(
            "telemetry_widgets",
            sa.Column("id", sa.String(length=64), primary_key=True),
            sa.Column(
                "user_id",
                sa.String(length=64),
                sa.ForeignKey("users.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("meta_id", sa.String(length=64), nullable=False),
            sa.Column("name", sa.String(length=128), nullable=False),
            sa.Column(
                "configuration",
                sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
                nullable=False,
            ),
            sa.Column("premium", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("created_at", sa.BigInteger(), nullable=False),
            sa.Column("updated_at", sa.BigInteger(), nullable=False),
        )
        op.create_index(
            "ix_telemetry_widgets_user_id",
            "telemetry_widgets",
            ["user_id"],
        )


def downgrade() -> None:
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    existing_tables = inspector.get_table_names()

    if "telemetry_widgets" in existing_tables:
        op.drop_table("telemetry_widgets")

    if "heart_rate_samples" in existing_tables:
        columns = [c["name"] for c in inspector.get_columns("heart_rate_samples")]
        if "battery_percent" in columns:
            op.drop_column("heart_rate_samples", "battery_percent")
