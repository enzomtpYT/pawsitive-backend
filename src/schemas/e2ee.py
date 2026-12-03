from typing import Any

from pydantic import BaseModel, ConfigDict, Field

E2EE_SLOT_PATTERN = r"^(state|phrase|device:[A-Za-z0-9_-]{1,100})$"


class E2eeSlotSchema(BaseModel):
    """One opaque wrapped-key slot in the user's client-side E2EE vault registry.

    ``data`` is client-wrapped ciphertext material; the server stores it verbatim
    and can never decrypt it.
    """

    model_config = ConfigDict(from_attributes=True, extra="ignore")

    slot: str = Field(..., min_length=1, max_length=128, pattern=E2EE_SLOT_PATTERN)
    wrap_type: str = Field("passphrase", min_length=1, max_length=32)
    data: dict[str, Any] = Field(default_factory=dict)


class E2eeRegistryRequest(BaseModel):
    """Batch upsert of vault slots (used for vault enable / device enrolment / state flips)."""

    model_config = ConfigDict(extra="ignore")

    slots: list[E2eeSlotSchema] = Field(default_factory=list)


class E2eeRegistryResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    slots: list[E2eeSlotSchema] = Field(default_factory=list)
    server_timestamp: int
