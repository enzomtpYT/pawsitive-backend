from pydantic import BaseModel, Field

from src.core.security import now_ms
from src.schemas.e2ee import E2eeSlotSchema
from src.schemas.entry import DayEntrySchema, EntryAudioSchema, EntryPhotoSchema
from src.schemas.heart_rate import WidgetEntitySchema
from src.schemas.taxonomy import (
    CategorySchema,
    CustomPaletteSchema,
    CustomTagSchema,
    ReminderSchema,
    UserSettingsSchema,
)


class BackupV2Payload(BaseModel):
    """Complete v2 user backup snapshot containing all user state."""

    version: int = 2
    exported_at: int = Field(default_factory=now_ms)
    settings: UserSettingsSchema = Field(default_factory=UserSettingsSchema)
    custom_palettes: list[CustomPaletteSchema] = Field(default_factory=list)
    categories: list[CategorySchema] = Field(default_factory=list)
    custom_tags: list[CustomTagSchema] = Field(default_factory=list)
    reminders: list[ReminderSchema] = Field(default_factory=list)
    entries: list[DayEntrySchema] = Field(default_factory=list)
    photos: list[EntryPhotoSchema] = Field(default_factory=list)
    audio: list[EntryAudioSchema] = Field(default_factory=list)
    e2ee_slots: list[E2eeSlotSchema] = Field(default_factory=list)
    telemetry_widgets: list[WidgetEntitySchema] = Field(default_factory=list)


class BackupImportSummary(BaseModel):
    status: str = "ok"
    detected_format: str  # "v2_envelope" or "pawsitive_legacy_array"
    imported_entries: int = 0
    imported_categories: int = 0
    imported_custom_tags: int = 0
    imported_custom_palettes: int = 0
    imported_reminders: int = 0
    settings_updated: bool = False
    server_timestamp: int = Field(default_factory=now_ms)
