"""E2EE vault registry + encrypted day entry payload columns

Revision ID: 002_e2ee_vault
Revises: 001_baseline_schema
Create Date: 2026-10-20 21:50:00.000000

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "002_e2ee_vault"
down_revision: Union[str, Sequence[str], None] = "001_baseline_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. e2ee_slots — opaque client-wrapped key-registry slots
    op.create_table(
        "e2ee_slots",
        sa.Column(
            "user_id",
            sa.String(length=64),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("slot", sa.String(length=128), primary_key=True),
        sa.Column("wrap_type", sa.String(length=32), nullable=False),
        sa.Column(
            "data",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            nullable=False,
        ),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
    )

    # 2. day_entries — E2EE payload columns
    op.add_column(
        "day_entries",
        sa.Column("is_encrypted", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column("day_entries", sa.Column("payload", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("day_entries", "payload")
    op.drop_column("day_entries", "is_encrypted")
    op.drop_table("e2ee_slots")
