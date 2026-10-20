from typing import Any

from sqlalchemy import BigInteger, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from src.core.database import Base, JSONVariant
from src.core.security import now_ms


class E2eeSlotModel(Base):
    """Encrypted key-registry slot for the client-side end-to-end encryption vault.

    Every stored value is opaque, client-wrapped ciphertext material produced by the
    Pawsitive Web client (passphrase-wrapped DEK blob, device-wrapped DEK blobs, or
    lightweight vault state). The server can never decrypt any of it:

    - slot ``state``         -> ``{"enabled": bool}`` vault toggle persisted by clients
    - slot ``phrase``        -> passphrase-wrapped data encryption key blob
    - slot ``device:<id>``   -> device-key-wrapped DEK blob for one device
    """

    __tablename__ = "e2ee_slots"

    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    slot: Mapped[str] = mapped_column(String(128), primary_key=True)
    wrap_type: Mapped[str] = mapped_column(String(32), nullable=False)
    data: Mapped[dict[str, Any]] = mapped_column(JSONVariant, nullable=False)
    updated_at: Mapped[int] = mapped_column(
        BigInteger, default=now_ms, onupdate=now_ms, nullable=False
    )
    created_at: Mapped[int] = mapped_column(BigInteger, default=now_ms, nullable=False)
