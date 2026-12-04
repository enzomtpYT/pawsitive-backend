"""Add oauth_device_codes table for RFC 8628 Device Authorization Grant

Revision ID: 009_oauth_device_codes
Revises: 008_smart_reminders_days_and_skip
Create Date: 2026-12-04 22:20:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "009_oauth_device_codes"
down_revision: str | Sequence[str] | None = "008_smart_reminders_days_and_skip"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _json_variant() -> sa.JSON:
    return sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    existing_tables = set(inspector.get_table_names())

    if "oauth_device_codes" not in existing_tables:
        op.create_table(
            "oauth_device_codes",
            sa.Column("id", sa.String(length=64), nullable=False),
            sa.Column("device_code_hash", sa.String(length=64), nullable=False),
            sa.Column("user_code", sa.String(length=16), nullable=False),
            sa.Column("client_id", sa.String(length=128), nullable=False),
            sa.Column("scopes", _json_variant(), nullable=False),
            sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
            sa.Column("user_id", sa.String(length=64), nullable=True),
            sa.Column("expires_at", sa.BigInteger(), nullable=False),
            sa.Column("interval", sa.Integer(), nullable=False, server_default="5"),
            sa.Column("last_polled_at", sa.BigInteger(), nullable=True),
            sa.Column("created_at", sa.BigInteger(), nullable=False),
            sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("device_code_hash"),
            sa.UniqueConstraint("user_code"),
        )
        op.create_index(
            "ix_oauth_device_codes_user_code",
            "oauth_device_codes",
            ["user_code"],
            unique=False,
        )
        op.create_index(
            "ix_oauth_device_codes_expires_at",
            "oauth_device_codes",
            ["expires_at"],
            unique=False,
        )
        op.create_index(
            "ix_oauth_device_codes_user_id",
            "oauth_device_codes",
            ["user_id"],
            unique=False,
        )


def downgrade() -> None:
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    existing_tables = set(inspector.get_table_names())

    if "oauth_device_codes" in existing_tables:
        existing_indexes = {idx["name"] for idx in inspector.get_indexes("oauth_device_codes")}
        for idx_name in (
            "ix_oauth_device_codes_user_id",
            "ix_oauth_device_codes_expires_at",
            "ix_oauth_device_codes_user_code",
        ):
            if idx_name in existing_indexes:
                op.drop_index(idx_name, table_name="oauth_device_codes")
        op.drop_table("oauth_device_codes")
