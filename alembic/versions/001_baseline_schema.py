"""Baseline database schema including heart rate persistence

Revision ID: 001_baseline_schema
Revises:
Create Date: 2026-10-20 17:45:00.000000

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "001_baseline_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. users
    op.create_table(
        "users",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("email", sa.String(length=255), nullable=True, unique=True),
        sa.Column("username", sa.String(length=128), nullable=False),
        sa.Column("avatar_url", sa.String(length=512), nullable=True),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
    )
    op.create_index("ix_users_email", "users", ["email"])

    # 2. oauth_accounts
    op.create_table(
        "oauth_accounts",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=64),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("provider_user_id", sa.String(length=128), nullable=False),
        sa.Column("provider_email", sa.String(length=255), nullable=True),
        sa.Column("provider_username", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
        sa.UniqueConstraint("provider", "provider_user_id", name="uq_oauth_provider_user"),
    )
    op.create_index("ix_oauth_accounts_user_id", "oauth_accounts", ["user_id"])

    # 3. api_tokens
    op.create_table(
        "api_tokens",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=64),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("token_prefix", sa.String(length=24), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False, unique=True),
        sa.Column(
            "scopes",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            nullable=False,
        ),
        sa.Column("last_used_at", sa.BigInteger(), nullable=True),
        sa.Column("expires_at", sa.BigInteger(), nullable=True),
        sa.Column("is_revoked", sa.Boolean(), default=False, nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
    )
    op.create_index("ix_api_tokens_user_id", "api_tokens", ["user_id"])
    op.create_index("ix_api_tokens_token_hash", "api_tokens", ["token_hash"])

    # 4. refresh_tokens
    op.create_table(
        "refresh_tokens",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=64),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("jti", sa.String(length=64), nullable=False, unique=True),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.Column("is_revoked", sa.Boolean(), default=False, nullable=False),
        sa.Column("revoked_at", sa.BigInteger(), nullable=True),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
    )
    op.create_index("ix_refresh_tokens_user_id", "refresh_tokens", ["user_id"])
    op.create_index("ix_refresh_tokens_jti", "refresh_tokens", ["jti"])

    # 5. user_settings
    op.create_table(
        "user_settings",
        sa.Column(
            "user_id",
            sa.String(length=64),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("theme_mode", sa.String(length=32), default="system", nullable=False),
        sa.Column("is_amoled", sa.Boolean(), default=False, nullable=False),
        sa.Column("active_palette_id", sa.String(length=64), default="classic", nullable=False),
        sa.Column("biometric_lock_enabled", sa.Boolean(), default=False, nullable=False),
        sa.Column(
            "extra_prefs",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            default=dict,
            nullable=False,
        ),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
        sa.Column("synced_at", sa.BigInteger(), nullable=False),
    )
    op.create_index("ix_user_settings_synced_at", "user_settings", ["synced_at"])

    # 6. categories
    op.create_table(
        "categories",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=64),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("type", sa.String(length=32), default="tags", nullable=False),
        sa.Column("unit", sa.String(length=64), nullable=True),
        sa.Column("sort_order", sa.Integer(), default=0, nullable=False),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
        sa.Column("synced_at", sa.BigInteger(), nullable=False),
        sa.Column("is_deleted", sa.Boolean(), default=False, nullable=False),
    )
    op.create_index(
        "ix_categories_user_synced", "categories", ["user_id", "synced_at"]
    )

    # 7. custom_tags
    op.create_table(
        "custom_tags",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=64),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("category_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
        sa.Column("synced_at", sa.BigInteger(), nullable=False),
        sa.Column("is_deleted", sa.Boolean(), default=False, nullable=False),
    )
    op.create_index(
        "ix_custom_tags_user_synced", "custom_tags", ["user_id", "synced_at"]
    )
    op.create_index(
        "ix_custom_tags_user_category", "custom_tags", ["user_id", "category_id"]
    )

    # 8. custom_palettes
    op.create_table(
        "custom_palettes",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=64),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column(
            "colors",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            nullable=False,
        ),
        sa.Column("is_custom", sa.Boolean(), default=True, nullable=False),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
        sa.Column("synced_at", sa.BigInteger(), nullable=False),
        sa.Column("is_deleted", sa.Boolean(), default=False, nullable=False),
    )
    op.create_index(
        "ix_custom_palettes_user_synced", "custom_palettes", ["user_id", "synced_at"]
    )

    # 9. reminders
    op.create_table(
        "reminders",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=64),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("hour", sa.Integer(), nullable=False),
        sa.Column("minute", sa.Integer(), nullable=False),
        sa.Column(
            "message",
            sa.String(length=256),
            default="How was your day today?",
            nullable=False,
        ),
        sa.Column("is_enabled", sa.Boolean(), default=True, nullable=False),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
        sa.Column("synced_at", sa.BigInteger(), nullable=False),
        sa.Column("is_deleted", sa.Boolean(), default=False, nullable=False),
    )
    op.create_index(
        "ix_reminders_user_synced", "reminders", ["user_id", "synced_at"]
    )

    # 10. day_entries
    op.create_table(
        "day_entries",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=64),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("date", sa.String(length=16), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column(
            "scores",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            default=list,
            nullable=False,
        ),
        sa.Column("palette_id", sa.String(length=64), default="classic", nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column(
            "tags",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            default=list,
            nullable=False,
        ),
        sa.Column(
            "emotions",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            default=list,
            nullable=False,
        ),
        sa.Column(
            "habits",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            default=dict,
            nullable=False,
        ),
        sa.Column(
            "images",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            default=list,
            nullable=False,
        ),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
        sa.Column("synced_at", sa.BigInteger(), nullable=False),
        sa.Column("is_deleted", sa.Boolean(), default=False, nullable=False),
        sa.UniqueConstraint("user_id", "date", name="uq_day_entries_user_date"),
    )
    op.create_index(
        "ix_day_entries_user_synced", "day_entries", ["user_id", "synced_at"]
    )

    # 11. entry_photos
    op.create_table(
        "entry_photos",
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
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.Column("is_deleted", sa.Boolean(), default=False, nullable=False),
    )
    op.create_index(
        "ix_entry_photos_user_sha256", "entry_photos", ["user_id", "sha256"]
    )
    op.create_index(
        "ix_entry_photos_user_entry", "entry_photos", ["user_id", "entry_id"]
    )

    # 12. heart_rate_samples
    op.create_table(
        "heart_rate_samples",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=64),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("bpm", sa.Integer(), nullable=False),
        sa.Column("measured_at", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
    )
    op.create_index(
        "ix_heart_rate_samples_user_id", "heart_rate_samples", ["user_id"]
    )
    op.create_index(
        "ix_heart_rate_samples_user_measured",
        "heart_rate_samples",
        ["user_id", "measured_at"],
    )


def downgrade() -> None:
    op.drop_table("heart_rate_samples")
    op.drop_table("entry_photos")
    op.drop_table("day_entries")
    op.drop_table("reminders")
    op.drop_table("custom_palettes")
    op.drop_table("custom_tags")
    op.drop_table("categories")
    op.drop_table("user_settings")
    op.drop_table("refresh_tokens")
    op.drop_table("api_tokens")
    op.drop_table("oauth_accounts")
    op.drop_table("users")
