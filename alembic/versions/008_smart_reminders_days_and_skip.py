"""Add smart reminder days and skip_if_logged columns

Revision ID: 008_smart_reminders_days_and_skip
Revises: 007_v130_hrv_goals_audio_and_health
Create Date: 2026-12-03 23:06:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "008_smart_reminders_days_and_skip"
down_revision: str | Sequence[str] | None = "007_v130_hrv_goals_audio_and_health"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _json_variant() -> sa.JSON:
    return sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    existing_tables = set(inspector.get_table_names())

    if "reminders" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("reminders")}
        if "days" not in cols:
            op.add_column(
                "reminders",
                sa.Column(
                    "days",
                    _json_variant(),
                    nullable=False,
                    server_default=sa.text("'[1, 2, 3, 4, 5, 6, 7]'"),
                ),
            )
        if "skip_if_logged" not in cols:
            op.add_column(
                "reminders",
                sa.Column(
                    "skip_if_logged",
                    sa.Boolean(),
                    nullable=False,
                    server_default=sa.false(),
                ),
            )


def downgrade() -> None:
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    existing_tables = set(inspector.get_table_names())

    if "reminders" in existing_tables:
        cols = {c["name"] for c in inspector.get_columns("reminders")}
        for col in ("skip_if_logged", "days"):
            if col in cols:
                op.drop_column("reminders", col)
