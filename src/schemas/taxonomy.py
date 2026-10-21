from typing import Annotated, Any, Literal

from pydantic import AliasChoices, BaseModel, BeforeValidator, ConfigDict, Field

from src.core.security import now_ms


def _coerce_bool(val: Any) -> bool:
    if isinstance(val, int):
        return val != 0
    return bool(val)


def _ensure_default_message(val: Any) -> str:
    if val is None or not str(val).strip():
        return "How was your day today?"
    return str(val).strip()


CoercedBool = Annotated[bool, BeforeValidator(_coerce_bool)]
ReminderMessage = Annotated[str, BeforeValidator(_ensure_default_message)]


class CategorySchema(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: str
    name: str = Field(..., min_length=1, max_length=4096)
    type: Literal["tags", "counter", "duration"] = "tags"
    unit: str | None = None
    sort_order: int = 0
    updated_at: int = Field(default_factory=now_ms)
    is_deleted: CoercedBool = False


class CustomTagSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: str
    category_id: str
    name: str = Field(..., min_length=1, max_length=4096)
    created_at: int = Field(default_factory=now_ms)
    updated_at: int = Field(default_factory=now_ms)
    is_deleted: CoercedBool = False


class CustomPaletteSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: str
    name: str = Field(..., min_length=1, max_length=4096)
    colors: list[int] = Field(..., min_length=5, max_length=5)
    is_custom: CoercedBool = Field(
        default=True,
        validation_alias=AliasChoices("is_custom", "isCustom"),
    )
    updated_at: int = Field(default_factory=now_ms)
    is_deleted: CoercedBool = False


class ReminderSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: str
    hour: int = Field(..., ge=0, le=23)
    minute: int = Field(..., ge=0, le=59)
    message: ReminderMessage = Field(default="How was your day today?", max_length=4096)
    is_enabled: CoercedBool = Field(
        default=True,
        validation_alias=AliasChoices("is_enabled", "isEnabled"),
    )
    updated_at: int = Field(default_factory=now_ms)
    is_deleted: CoercedBool = False


class UserSettingsSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    theme_mode: Literal["system", "light", "dark"] = "system"
    is_amoled: CoercedBool = False
    active_palette_id: str = "classic"
    biometric_lock_enabled: CoercedBool = False
    extra_prefs: dict[str, Any] = Field(default_factory=dict)
    updated_at: int = Field(default_factory=now_ms)
