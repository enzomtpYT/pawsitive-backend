import time
from typing import Any

import jwt
from fastapi import (
    APIRouter,
    Body,
    Depends,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import (
    AuthContext,
    authenticate_token_string,
    get_auth_context,
    get_db,
    require_scope,
)
from src.core.security import (
    API_TOKEN_PREFIX,
    decode_jwt_token,
    hash_api_token,
    now_ms,
)
from src.models.user import ApiToken, RefreshToken, User
from src.schemas.heart_rate import (
    HeartRateLatestResponse,
    HeartRateWriteRequest,
    ProfileResponse,
    TokenValidationResponse,
)
from src.services.heart_rate_service import HeartRateService

router = APIRouter(tags=["Telemetry & Heart Rate"])


@router.post("/data", response_model=dict[str, str])
async def write_heart_rate(
    payload: HeartRateWriteRequest,
    auth: AuthContext = Depends(require_scope("data:heart_rate:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """Ingest heart rate reading for the authenticated user."""
    await HeartRateService.record_sample(
        user_id=auth.user_id,
        heart_rate=payload.data.heart_rate,
        measured_at=payload.measured_at,
        db=db,
    )
    return {"status": "ok"}


@router.get(
    "/data/heart_rate/latest",
    response_model=HeartRateLatestResponse,
    responses={
        200: {"description": "Latest heart rate reading"},
        412: {"description": "User has no heart rate data recorded yet"},
    },
)
async def read_latest_heart_rate(
    response_mode: str = Query(
        default="json",
        description="Response format: 'json' or 'text_plain_only_heart_rate'",
    ),
    auth: AuthContext = Depends(require_scope("data:heart_rate:read")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Read the latest recorded heart rate reading for the authenticated user."""
    sample = await HeartRateService.get_latest_sample(auth.user_id, db=db)
    if sample is None:
        raise HTTPException(
            status_code=status.HTTP_412_PRECONDITION_FAILED,
            detail="User doesn't have any heart rate data",
        )

    if response_mode == "text_plain_only_heart_rate":
        return PlainTextResponse(
            content=str(sample.data.heart_rate),
            media_type="text/plain; charset=UTF-8",
        )

    return Response(
        content=sample.model_dump_json(),
        media_type="application/json",
    )


@router.websocket("/data/real_time")
async def stream_real_time_heart_rate(
    websocket: WebSocket,
    access_token: str | None = Query(default=None),
    response_mode: str = Query(default="json"),
    db: AsyncSession = Depends(get_db),
) -> None:
    """Live bidirectional WebSocket stream of heart rate telemetry."""
    # Authenticate token from query param or subprotocol
    raw_token = access_token
    if not raw_token:
        # Check Sec-WebSocket-Protocol header fallback
        protocol_header = websocket.headers.get("sec-websocket-protocol")
        if protocol_header:
            raw_token = protocol_header.split(",")[0].strip()

    if not raw_token:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    try:
        auth = await authenticate_token_string(raw_token, db)
    except HTTPException:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    # Check read scope
    valid_read_scopes = {"heart_rate:read", "data:heart_rate:read", "*"}
    if not any(s in auth.scopes for s in valid_read_scopes):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    registered = await HeartRateService.register_subscriber(auth.user_id, websocket, response_mode)
    if not registered:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await websocket.accept()

    try:
        while True:
            # Keepalive receiver loop; allows client to send ping or disconnect
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        await HeartRateService.unregister_subscriber(auth.user_id, websocket)


@router.get("/token/validate", response_model=TokenValidationResponse)
async def validate_token(
    request: Request,
    auth: AuthContext = Depends(get_auth_context),
    db: AsyncSession = Depends(get_db),
) -> TokenValidationResponse:
    """Validate token and return its client_id, scopes, remaining lifetime, and profile_id."""
    # Extract raw token string
    auth_header = request.headers.get("authorization")
    raw_token = ""
    if auth_header and auth_header.startswith("Bearer "):
        raw_token = auth_header.removeprefix("Bearer ").strip()
    elif "access_token" in request.query_params:
        raw_token = request.query_params["access_token"]

    if raw_token.startswith(API_TOKEN_PREFIX):
        token_hash = hash_api_token(raw_token)
        stmt = select(ApiToken).where(ApiToken.token_hash == token_hash)
        token_row = (await db.execute(stmt)).scalar_one_or_none()
        expires_in = 31536000
        client_id = "pawsitive-api-client"
        if token_row is not None:
            client_id = token_row.id
            if token_row.expires_at is not None:
                expires_in = max(0, int((token_row.expires_at - now_ms()) / 1000))
        return TokenValidationResponse(
            token=raw_token,
            client_id=client_id,
            expires_in=expires_in,
            profile_id=auth.user_id,
            scopes=auth.scopes,
        )

    # JWT token
    expires_in = 86400
    try:
        payload = decode_jwt_token(raw_token)
        exp = payload.get("exp")
        if exp:
            expires_in = max(0, int(exp - time.time()))
    except (jwt.PyJWTError, ValueError):
        pass

    return TokenValidationResponse(
        token=raw_token,
        client_id="pawsitive-oidc-client",
        expires_in=expires_in,
        profile_id=auth.user_id,
        scopes=auth.scopes,
    )


@router.get("/profile", response_model=ProfileResponse)
async def get_telemetry_profile(
    auth: AuthContext = Depends(get_auth_context),
    db: AsyncSession = Depends(get_db),
) -> ProfileResponse:
    """Get profile information for telemetry clients."""
    user = await db.get(User, auth.user_id)
    username = user.username if user else "user"
    sample = await HeartRateService.get_latest_sample(auth.user_id, db=db)
    has_heart_rate = sample is not None
    return ProfileResponse(
        channel="",
        username=username,
        mobile_login=True,
        heart_rate=has_heart_rate,
    )


@router.post("/oauth2/revoke", status_code=status.HTTP_200_OK)
async def revoke_oauth_token(
    request: Request,
    token: str | None = Form(default=None),
    payload: dict[str, Any] | None = Body(default=None),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """Revoke an authorization token (RFC 7009)."""
    raw_token = token
    if not raw_token and payload and isinstance(payload, dict):
        raw_token = payload.get("token")

    auth_header = request.headers.get("authorization")
    auth_ctx: AuthContext | None = None
    if auth_header and auth_header.startswith("Bearer "):
        caller_token = auth_header.removeprefix("Bearer ").strip()
        try:
            auth_ctx = await authenticate_token_string(caller_token, db)
        except HTTPException:
            auth_ctx = None

    if not raw_token:
        if auth_ctx and auth_header:
            raw_token = auth_header.removeprefix("Bearer ").strip()
        else:
            return {"status": "ok"}

    if raw_token.startswith(API_TOKEN_PREFIX):
        token_hash = hash_api_token(raw_token)
        stmt = select(ApiToken).where(ApiToken.token_hash == token_hash)
        token_row = (await db.execute(stmt)).scalar_one_or_none()
        if token_row is not None:
            if auth_ctx and auth_ctx.user_id != token_row.user_id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cannot revoke token belonging to another user",
                )
            token_row.is_revoked = True
            await db.commit()
        return {"status": "ok"}

    try:
        decoded = decode_jwt_token(raw_token)
        jti = decoded.get("jti")
        sub = decoded.get("sub")
        if auth_ctx and auth_ctx.user_id != sub:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot revoke token belonging to another user",
            )
        if jti:
            stmt = select(RefreshToken).where(RefreshToken.jti == jti)
            stored_refresh = (await db.execute(stmt)).scalar_one_or_none()
            if stored_refresh is not None:
                stored_refresh.is_revoked = True
                stored_refresh.revoked_at = now_ms()
                await db.commit()
        elif sub:
            stmt = select(RefreshToken).where(
                RefreshToken.user_id == sub, RefreshToken.is_revoked.is_(False)
            )
            rows = (await db.execute(stmt)).scalars().all()
            for r in rows:
                r.is_revoked = True
                r.revoked_at = now_ms()
            await db.commit()
    except (jwt.PyJWTError, ValueError):
        pass

    return {"status": "ok"}
