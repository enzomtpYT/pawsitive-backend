"""Security hardening columns, TEXT taxonomy alignment, and duplicate index cleanup

Revision ID: 005_security_hardening_and_schema_sync
Revises: 004_optimize_indexes
Create Date: 2026-12-03 22:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "005_security_hardening_and_schema_sync"
down_revision: str | Sequence[str] | None = "004_optimize_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    existing_tables = set(inspector.get_table_names())
    is_pg = conn.dialect.name == "postgresql"

    # 1. Align encrypted taxonomy columns to Text so pawenc1: ciphertexts never truncate
    for table_name, col_name in (
        ("categories", "name"),
        ("custom_tags", "name"),
        ("reminders", "message"),
        ("custom_palettes", "name"),
    ):
        if table_name in existing_tables:
            if is_pg:
                op.alter_column(
                    table_name,
                    col_name,
                    existing_type=sa.String(length=256),
                    type_=sa.Text(),
                    existing_nullable=False,
                )
            else:
                with op.batch_alter_table(table_name) as batch_op:
                    batch_op.alter_column(
                        col_name,
                        existing_type=sa.String(length=256),
                        type_=sa.Text(),
                        existing_nullable=False,
                    )

    # 2. Scope-bound refresh tokens (C1)
    if "refresh_tokens" in existing_tables:
        rt_cols = {c["name"] for c in inspector.get_columns("refresh_tokens")}
        if "scopes" not in rt_cols:
            op.add_column(
                "refresh_tokens",
                sa.Column(
                    "scopes",
                    sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
                    nullable=True,
                ),
            )
        if "client_id" not in rt_cols:
            op.add_column(
                "refresh_tokens",
                sa.Column("client_id", sa.String(length=128), nullable=True),
            )
        if "token_class" not in rt_cols:
            op.add_column(
                "refresh_tokens",
                sa.Column(
                    "token_class",
                    sa.String(length=32),
                    nullable=False,
                    server_default="interactive",
                ),
            )

        rt_idx = {idx["name"] for idx in inspector.get_indexes("refresh_tokens")}
        if "ix_refresh_tokens_jti" in rt_idx:
            op.drop_index("ix_refresh_tokens_jti", table_name="refresh_tokens")

    # 3. User-level token revocation floor (users.token_valid_after)
    if "users" in existing_tables:
        user_cols = {c["name"] for c in inspector.get_columns("users")}
        if "token_valid_after" not in user_cols:
            op.add_column(
                "users",
                sa.Column(
                    "token_valid_after",
                    sa.BigInteger(),
                    nullable=False,
                    server_default="0",
                ),
            )
        user_idx = {idx["name"] for idx in inspector.get_indexes("users")}
        if "ix_users_email" in user_idx:
            op.drop_index("ix_users_email", table_name="users")

    # 4. Drop redundant non-unique index duplicating UNIQUE constraint on api_tokens.token_hash
    if "api_tokens" in existing_tables:
        tok_idx = {idx["name"] for idx in inspector.get_indexes("api_tokens")}
        if "ix_api_tokens_token_hash" in tok_idx:
            op.drop_index("ix_api_tokens_token_hash", table_name="api_tokens")


def downgrade() -> None:
    conn = op.get_bind()
    inspector = sa.inspect(conn)
    existing_tables = set(inspector.get_table_names())

    if "api_tokens" in existing_tables:
        tok_idx = {idx["name"] for idx in inspector.get_indexes("api_tokens")}
        if "ix_api_tokens_token_hash" not in tok_idx:
            op.create_index("ix_api_tokens_token_hash", "api_tokens", ["token_hash"])

    if "users" in existing_tables:
        user_idx = {idx["name"] for idx in inspector.get_indexes("users")}
        if "ix_users_email" not in user_idx:
            op.create_index("ix_users_email", "users", ["email"])
        user_cols = {c["name"] for c in inspector.get_columns("users")}
        if "token_valid_after" in user_cols:
            op.drop_column("users", "token_valid_after")

    if "refresh_tokens" in existing_tables:
        rt_idx = {idx["name"] for idx in inspector.get_indexes("refresh_tokens")}
        if "ix_refresh_tokens_jti" not in rt_idx:
            op.create_index("ix_refresh_tokens_jti", "refresh_tokens", ["jti"])
        rt_cols = {c["name"] for c in inspector.get_columns("refresh_tokens")}
        for col_name in ("token_class", "client_id", "scopes"):
            if col_name in rt_cols:
                op.drop_column("refresh_tokens", col_name)
