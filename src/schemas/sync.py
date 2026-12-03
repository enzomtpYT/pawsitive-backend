from pydantic import BaseModel, Field

from src.schemas.entry import DayEntrySchema
from src.schemas.taxonomy import (
    CategorySchema,
    CustomPaletteSchema,
    CustomTagSchema,
    ReminderSchema,
    UserSettingsSchema,
)


class EntryPushRequest(BaseModel):
    entries: list[DayEntrySchema] = Field(..., max_length=5000)


class EntryPushResponse(BaseModel):
    status: str = "ok"
    synced_ids: list[str]
    rejected_ids: list[str] = Field(default_factory=list)
    server_timestamp: int


class EntryPullResponse(BaseModel):
    entries: list[DayEntrySchema]
    server_timestamp: int


class UnifiedSyncPushRequest(BaseModel):
    """Unified LWW batch push across all user entities."""

    entries: list[DayEntrySchema] = Field(default_factory=list, max_length=5000)
    categories: list[CategorySchema] = Field(default_factory=list, max_length=500)
    custom_tags: list[CustomTagSchema] = Field(default_factory=list, max_length=2000)
    custom_palettes: list[CustomPaletteSchema] = Field(default_factory=list, max_length=100)
    reminders: list[ReminderSchema] = Field(default_factory=list, max_length=100)
    settings: UserSettingsSchema | None = None


class UnifiedSyncPushResponse(BaseModel):
    status: str = "ok"
    synced_entry_ids: list[str] = Field(default_factory=list)
    rejected_entry_ids: list[str] = Field(default_factory=list)
    synced_category_ids: list[str] = Field(default_factory=list)
    synced_tag_ids: list[str] = Field(default_factory=list)
    synced_palette_ids: list[str] = Field(default_factory=list)
    synced_reminder_ids: list[str] = Field(default_factory=list)
    settings_synced: bool = False
    total_server_entries: int = 0
    server_timestamp: int


class UnifiedSyncPullResponse(BaseModel):
    entries: list[DayEntrySchema] = Field(default_factory=list)
    categories: list[CategorySchema] = Field(default_factory=list)
    custom_tags: list[CustomTagSchema] = Field(default_factory=list)
    custom_palettes: list[CustomPaletteSchema] = Field(default_factory=list)
    reminders: list[ReminderSchema] = Field(default_factory=list)
    settings: UserSettingsSchema | None = None
    total_server_entries: int = 0
    next_cursor: str | None = None
    has_more: bool = False
    server_timestamp: int


class SyncStatusResponse(BaseModel):
    has_changes: bool
    latest_server_timestamp: int
    total_server_entries: int
