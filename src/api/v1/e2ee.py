from fastapi import APIRouter, Depends, Query
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import AuthContext, require_scope
from src.core.database import get_db
from src.models.e2ee import E2eeSlotModel
from src.schemas.e2ee import E2eeRegistryRequest, E2eeRegistryResponse
from src.services.e2ee_service import E2eeService

router = APIRouter(prefix="/e2ee", tags=["End-to-End Encryption Vault Registry"])


@router.get("/slots", response_model=E2eeRegistryResponse)
async def get_registry(
    auth: AuthContext = Depends(require_scope("e2ee:read")),
    db: AsyncSession = Depends(get_db),
) -> E2eeRegistryResponse:
    """Return every vault slot for the authenticated user (all opaque ciphertext)."""
    return await E2eeService.read_registry(db=db, user_id=auth.user_id)


@router.put("/slots", response_model=E2eeRegistryResponse)
async def put_registry(
    payload: E2eeRegistryRequest,
    force_reset: bool = Query(default=False),
    auth: AuthContext = Depends(require_scope("e2ee:write")),
    db: AsyncSession = Depends(get_db),
) -> E2eeRegistryResponse:
    """Upsert wrapped-key slots. Values are stored verbatim; only clients can decrypt."""
    return await E2eeService.write_registry(
        db=db, user_id=auth.user_id, payload=payload, force_reset=force_reset
    )


@router.delete("/slots/{slot}", response_model=E2eeRegistryResponse)
async def delete_slot(
    slot: str,
    auth: AuthContext = Depends(require_scope("e2ee:write")),
    db: AsyncSession = Depends(get_db),
) -> E2eeRegistryResponse:
    """Remove one vault slot (device unenrolment or full vault teardown)."""
    stmt = delete(E2eeSlotModel).where(
        E2eeSlotModel.user_id == auth.user_id, E2eeSlotModel.slot == slot
    )
    await db.execute(stmt)
    await db.commit()
    return await E2eeService.read_registry(db=db, user_id=auth.user_id)
