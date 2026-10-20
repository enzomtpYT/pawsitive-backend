import json
from typing import Annotated, Any

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator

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


JsonStrList = Annotated[list[str], BeforeValidator(_parse_json_list_str)]
JsonIntList = Annotated[list[int], BeforeValidator(_parse_json_list_int)]
JsonHabitsDict = Annotated[dict[str, float], BeforeValidator(_parse_json_habits)]


class DayEntrySchema(BaseModel):
    """Compatible with both REST JSON payloads and Pawsitive's SQLite DayEntry.toMap().

    E2EE-aware entries carry the real journal content only inside `payload`
    (AES-GCM ciphertext, prefixed `pawenc1:`); every plaintext field then holds a
    fixed server-side placeholder (score=1, empty lists) so nothing leaks.
    """

    model_config = ConfigDict(from_attributes=True, populate_by_name=True, extra="ignore")

    id: str
    user_id: str | None = None
    date: str = Field(..., pattern=r"^\d{4}-\d{1,2}-\d{1,2}$")
    score: int = Field(default=1, ge=1, le=5)
    scores: JsonIntList = Field(default_factory=list)
    palette_id: str = "classic"
    notes: str | None = None
    tags: JsonStrList = Field(default_factory=list)
    emotions: JsonStrList = Field(default_factory=list)
    habits: JsonHabitsDict = Field(default_factory=dict)
    images: JsonStrList = Field(default_factory=list)
    created_at: int = Field(default_factory=now_ms)
    updated_at: int = Field(default_factory=now_ms)
    is_deleted: CoercedBool = False
    is_encrypted: bool = False
    payload: str | None = None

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
            self.palette_id = "classic"
            self.notes = None
            self.tags = []
            self.emotions = []
            self.habits = {}
            self.images = []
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
