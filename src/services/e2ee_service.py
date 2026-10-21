from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.security import now_ms
from src.models.e2ee import E2eeSlotModel
from src.schemas.e2ee import E2eeRegistryRequest, E2eeRegistryResponse, E2eeSlotSchema

VAULT_STATE_SLOT = "state"


class E2eeService:
    """Dumb-and-secure registry for opaque, client-wrapped E2EE key material.

    The server never holds plaintext keys or plaintext journal content. It only
    persists whatever wrapped blobs authenticated clients upload, and exposes the
    ``state`` slot so the sync engine can tell whether journal encryption is on.
    """

    @staticmethod
    async def read_registry(db: AsyncSession, user_id: str) -> E2eeRegistryResponse:
        stmt = (
            select(E2eeSlotModel)
            .where(E2eeSlotModel.user_id == user_id)
            .order_by(E2eeSlotModel.slot.asc())
        )
        rows = (await db.execute(stmt)).scalars().all()
        return E2eeRegistryResponse(
            slots=[E2eeSlotSchema.model_validate(r) for r in rows],
            server_timestamp=now_ms(),
        )

    @staticmethod
    async def write_registry(
        db: AsyncSession,
        user_id: str,
        payload: E2eeRegistryRequest,
        force_reset: bool = False,
    ) -> E2eeRegistryResponse:
        stamp = now_ms()
        for item in payload.slots:
            existing = await db.get(E2eeSlotModel, (user_id, item.slot))
            # Protect against accidentally overwriting an existing master vault passphrase slot
            if (
                item.slot == "phrase"
                and item.wrap_type == "passphrase"
                and existing is not None
                and not force_reset
                and existing.data != item.data
            ):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        "An encrypted vault already exists for this account. Unlock or link "
                        "with your existing passphrase. To wipe and replace your vault, "
                        "pass force_reset=true."
                    ),
                )
            if existing is None:
                db.add(
                    E2eeSlotModel(
                        user_id=user_id,
                        slot=item.slot,
                        wrap_type=item.wrap_type,
                        data=item.data,
                        created_at=stamp,
                        updated_at=stamp,
                    )
                )
            else:
                existing.wrap_type = item.wrap_type
                existing.data = item.data
                existing.updated_at = stamp
        await db.commit()
        return await E2eeService.read_registry(db=db, user_id=user_id)

    @staticmethod
    async def is_enabled(db: AsyncSession, user_id: str) -> bool:
        """True when the user's vault ``state`` slot says journal encryption is on."""
        row = await db.get(E2eeSlotModel, (user_id, VAULT_STATE_SLOT))
        return bool(row is not None and row.data.get("enabled") is True)

    @staticmethod
    async def set_enabled(db: AsyncSession, user_id: str, enabled: bool) -> None:
        """Flip (or seed) the vault ``state`` slot."""
        stamp = now_ms()
        row = await db.get(E2eeSlotModel, (user_id, VAULT_STATE_SLOT))
        if row is None:
            db.add(
                E2eeSlotModel(
                    user_id=user_id,
                    slot=VAULT_STATE_SLOT,
                    wrap_type="state",
                    data={"enabled": enabled},
                    created_at=stamp,
                    updated_at=stamp,
                )
            )
        else:
            row.data = {"enabled": enabled}
            row.updated_at = stamp
        await db.commit()
