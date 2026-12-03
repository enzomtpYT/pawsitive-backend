import json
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


def _validate_reminder_days(val: Any) -> list[int]:
    if val is None:
        return [1, 2, 3, 4, 5, 6, 7]
    if isinstance(val, str):
        try:
            val = json.loads(val)
        except json.JSONDecodeError as err:
            raise ValueError("days must be a list of ISO weekdays (1..7)") from err
    if not isinstance(val, list):
        raise ValueError("days must be a list of ISO weekdays (1..7)")
    if not val:
        raise ValueError("days must contain at least one weekday (1..7)")
    seen: set[int] = set()
    for item in val:
        if isinstance(item, bool) or not isinstance(item, int):
            raise ValueError("days entries must be integers between 1 and 7")
        if item < 1 or item > 7:
            raise ValueError("days entries must be between 1 (Mon) and 7 (Sun)")
        if item in seen:
            raise ValueError("days must not contain duplicate weekdays")
        seen.add(item)
    return sorted(seen)


CoercedBool = Annotated[bool, BeforeValidator(_coerce_bool)]
ReminderMessage = Annotated[str, BeforeValidator(_ensure_default_message)]
ReminderDays = Annotated[list[int], BeforeValidator(_validate_reminder_days)]


class CategorySchema(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=4096)
    type: Literal["tags", "counter", "duration"] = "tags"
    unit: str | None = Field(default=None, max_length=64)
    goal_value: float | None = Field(default=None, gt=0)
    goal_period: Literal["daily", "weekly"] | None = None
    sort_order: int = 0
    updated_at: int = Field(default_factory=now_ms)
    is_deleted: CoercedBool = False


class CustomTagSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: str = Field(..., min_length=1, max_length=64)
    category_id: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=4096)
    created_at: int = Field(default_factory=now_ms)
    updated_at: int = Field(default_factory=now_ms)
    is_deleted: CoercedBool = False


class CustomPaletteSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: str = Field(..., min_length=1, max_length=64)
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

    id: str = Field(..., min_length=1, max_length=64)
    hour: int = Field(..., ge=0, le=23)
    minute: int = Field(..., ge=0, le=59)
    message: ReminderMessage = Field(default="How was your day today?", max_length=4096)
    is_enabled: CoercedBool = Field(
        default=True,
        validation_alias=AliasChoices("is_enabled", "isEnabled"),
    )
    days: ReminderDays = Field(default_factory=lambda: [1, 2, 3, 4, 5, 6, 7])
    skip_if_logged: CoercedBool = Field(
        default=False,
        validation_alias=AliasChoices("skip_if_logged", "skipIfLogged"),
    )
    updated_at: int = Field(default_factory=now_ms)
    is_deleted: CoercedBool = False


class UserSettingsSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    theme_mode: Literal["system", "light", "dark"] = "system"
    is_amoled: CoercedBool = False
    active_palette_id: str = Field(default="classic", max_length=64)
    biometric_lock_enabled: CoercedBool = False
    extra_prefs: dict[str, Any] = Field(default_factory=dict)
    updated_at: int = Field(default_factory=now_ms)
