import json
from datetime import date as calendar_date
from typing import Annotated, Any

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from src.core.security import now_ms
from src.schemas.taxonomy import CoercedBool


def _parse_json_list_str(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, list):
        return [str(item) for item in val]
    if isinstance(val, str):
        val_stripped = val.strip()
        if not val_stripped:
            return []
        try:
            decoded = json.loads(val_stripped)
            if isinstance(decoded, list):
                return [str(item) for item in decoded]
        except ValueError:
            pass
    return []


def _parse_json_list_int(val: Any) -> list[int]:
    if val is None:
        return []
    if isinstance(val, list):
        return [int(item) for item in val]
    if isinstance(val, str):
        val_stripped = val.strip()
        if not val_stripped:
            return []
        try:
            decoded = json.loads(val_stripped)
            if isinstance(decoded, list):
                return [int(item) for item in decoded]
        except ValueError:
            pass
    return []


def _parse_json_habits(val: Any) -> dict[str, float]:
    if val is None:
        return {}
    if isinstance(val, dict):
        return {str(k): float(v) for k, v in val.items()}
    if isinstance(val, str):
        val_stripped = val.strip()
        if not val_stripped:
            return {}
        try:
            decoded = json.loads(val_stripped)
            if isinstance(decoded, dict):
                return {str(k): float(v) for k, v in decoded.items()}
        except ValueError:
            pass
    return {}


def _parse_json_list_dict(val: Any) -> list[dict[str, Any]]:
    if val is None:
        return []
    if isinstance(val, list):
        return [item for item in val if isinstance(item, dict)]
    if isinstance(val, str):
        val_stripped = val.strip()
        if not val_stripped:
            return []
        try:
            decoded = json.loads(val_stripped)
            if isinstance(decoded, list):
                return [item for item in decoded if isinstance(item, dict)]
        except ValueError:
            pass
    return []


def _parse_json_metrics(val: Any) -> dict[str, float | int]:
    if val is None:
        return {}
    if isinstance(val, dict):
        out: dict[str, float | int] = {}
        for k, v in val.items():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                out[str(k)] = v
        return out
    if isinstance(val, str):
        val_stripped = val.strip()
        if not val_stripped:
            return {}
        try:
            decoded = json.loads(val_stripped)
            if isinstance(decoded, dict):
                return {
                    str(k): v
                    for k, v in decoded.items()
                    if isinstance(v, (int, float)) and not isinstance(v, bool)
                }
        except ValueError:
            pass
    return {}


JsonStrList = Annotated[list[str], BeforeValidator(_parse_json_list_str)]
JsonIntList = Annotated[list[int], BeforeValidator(_parse_json_list_int)]
JsonHabitsDict = Annotated[dict[str, float], BeforeValidator(_parse_json_habits)]
JsonDictList = Annotated[list[dict[str, Any]], BeforeValidator(_parse_json_list_dict)]
JsonMetricsDict = Annotated[dict[str, float | int], BeforeValidator(_parse_json_metrics)]


class DayEntrySchema(BaseModel):
    """Compatible with both REST JSON payloads and Pawsitive's SQLite DayEntry.toMap().

    E2EE-aware entries carry the real journal content only inside `payload`
    (AES-GCM ciphertext, prefixed `pawenc1:`); every plaintext field then holds a
    fixed server-side placeholder (score=1, empty lists) so nothing leaks.
    """

    model_config = ConfigDict(from_attributes=True, populate_by_name=True, extra="ignore")

    id: str = Field(..., min_length=1, max_length=64)
    user_id: str | None = Field(default=None, max_length=64)
    date: str = Field(..., pattern=r"^\d{4}-\d{1,2}-\d{1,2}$")
    score: int = Field(default=1, ge=1, le=5)
    scores: JsonIntList = Field(default_factory=list, max_length=100)
    score_timestamps: JsonIntList = Field(default_factory=list, max_length=100)
    palette_id: str = Field(default="classic", max_length=64)
    notes: str | None = Field(default=None, max_length=200_000)
    tags: JsonStrList = Field(default_factory=list, max_length=200)
    emotions: JsonStrList = Field(default_factory=list, max_length=200)
    habits: JsonHabitsDict = Field(default_factory=dict)
    images: JsonStrList = Field(default_factory=list, max_length=50)
    audio_notes: JsonDictList = Field(default_factory=list, max_length=30)
    health_metrics: JsonMetricsDict = Field(default_factory=dict)
    created_at: int = Field(default_factory=now_ms)
    updated_at: int = Field(default_factory=now_ms)
    is_deleted: CoercedBool = False
    is_encrypted: bool = False
    payload: str | None = Field(default=None, max_length=500_000)

    @field_validator("date")
    @classmethod
    def validate_real_calendar_date(cls, value: str) -> str:
        parts = value.split("-")
        try:
            year, month, day = int(parts[0]), int(parts[1]), int(parts[2])
            calendar_date(year, month, day)
        except (ValueError, IndexError) as err:
            raise ValueError(f"Invalid calendar date: '{value}'") from err
        return value

    @model_validator(mode="after")
    def ensure_scores_not_empty(self) -> "DayEntrySchema":
        if not self.scores:
            self.scores = [self.score]
        return self

    @model_validator(mode="after")
    def enforce_encrypted_shape(self) -> "DayEntrySchema":
        if self.is_encrypted:
            # Never let plaintext sneak past alongside an encrypted payload.
            self.score = 1
            self.scores = [1]
            self.score_timestamps = []
            self.palette_id = "classic"
            self.notes = None
            self.tags = []
            self.emotions = []
            self.habits = {}
            self.images = []
            self.audio_notes = []
            self.health_metrics = {}
            if not self.payload:
                raise ValueError("Encrypted entries must carry a `payload` blob")
        else:
            self.payload = None
        return self


class EntryPhotoSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    user_id: str
    entry_id: str | None = None
    sha256: str
    storage_backend: str
    original_filename: str
    mime_type: str
    size_bytes: int
    created_at: int
    is_deleted: bool = False
    download_url: str | None = None


class EntryAudioSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    user_id: str
    entry_id: str | None = None
    sha256: str
    storage_backend: str
    original_filename: str
    mime_type: str
    size_bytes: int
    duration_ms: int | None = None
    created_at: int
    is_deleted: bool = False
    download_url: str | None = None
