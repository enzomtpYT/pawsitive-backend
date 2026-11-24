import html
import json
import secrets
import time
import uuid
from datetime import datetime
from typing import Any
from urllib.parse import urlencode, urlparse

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
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import (
    AuthContext,
    authenticate_token_string,
    get_auth_context,
    get_db,
    invalidate_api_token_cache,
    require_scope,
)
from src.core.config import get_settings
from src.core.database import get_session_factory
from src.core.security import (
    API_TOKEN_PREFIX,
    create_refresh_token,
    decode_jwt_token,
    generate_api_token,
    hash_api_token,
    now_ms,
)
from src.models.user import ApiToken, RefreshToken, User
from src.schemas.heart_rate import (
    BatteryLevelLatestResponse,
    DailyHeartRateHistoryResponse,
    HeartRateLatestResponse,
    HeartRateStatisticsResponse,
    HeartRateWriteRequest,
    IngestionPausePayload,
    IngestionPauseRequest,
    ProfileResponse,
    PublicWidgetOverlayResponse,
    SessionBridgeStartRequest,
    SessionBridgeStatusResponse,
    TokenValidationResponse,
    WatchPairApproveRequest,
    WatchPairInitResponse,
    WatchPairPollResponse,
    WidgetCreateRequest,
    WidgetListResponse,
    WidgetSingleResponse,
    WidgetUpdateRequest,
)
from src.services.auth_service import VALID_API_SCOPES, AuthService
from src.services.heart_rate_service import HeartRateService

router = APIRouter(tags=["Telemetry & Heart Rate"])

# In-memory store for short-lived 6-digit Wear OS pairing codes:
# code -> {"expires_at_ms": int, "access_token": str | None, "server_url": str | None}
_WATCH_PAIR_CODES: dict[str, dict[str, Any]] = {}


def _parse_measured_at_ms(raw_ts: Any) -> int:
    if isinstance(raw_ts, (int, float)):
        return int(raw_ts)
    if isinstance(raw_ts, str) and raw_ts.strip():
        cleaned = raw_ts.strip()
        if cleaned.isdigit():
            return int(cleaned)
        try:
            iso = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
            return int(datetime.fromisoformat(iso).timestamp() * 1000)
        except ValueError:
            pass
    return now_ms()


@router.post("/data", response_model=dict[str, str])
async def write_heart_rate(
    payload: HeartRateWriteRequest,
    auth: AuthContext = Depends(get_auth_context),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """Ingest heart rate reading and/or device battery level for the authenticated user."""
    raw_hr = payload.data.heart_rate
    raw_bat = (
        payload.data.battery_level
        if payload.data.battery_level is not None
        else payload.data.battery
    )

    if raw_hr is None and raw_bat is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error_code": "6007",
                "error_message": "error_invalid_write_request",
            },
        )

    if raw_hr is not None and not auth.has_scope("data:heart_rate:write"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing required token scope: 'data:heart_rate:write'",
        )

    if raw_bat is not None and not auth.has_scope("data:battery_level:write"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing required token scope: 'data:battery_level:write'",
        )

    hr_val = round(raw_hr) if raw_hr is not None else None
    bat_val: int | None = None
    if isinstance(raw_bat, (int, float)):
        bat_val = round(raw_bat)
    elif isinstance(raw_bat, dict):
        pct = raw_bat.get("percent")
        if isinstance(pct, (int, float)):
            bat_val = round(pct)

    measured_ms = _parse_measured_at_ms(payload.measured_at)

    await HeartRateService.record_telemetry(
        user_id=auth.user_id,
        heart_rate=hr_val,
        battery_percent=bat_val,
        measured_at=measured_ms,
        db=db,
    )
    return {"status": "ok"}


@router.post("/watch/pair/init", response_model=WatchPairInitResponse)
async def init_watch_pairing() -> WatchPairInitResponse:
    """Generate a short-lived 6-digit pairing code for a standalone Wear OS watch."""
    now = now_ms()
    expired = [k for k, v in _WATCH_PAIR_CODES.items() if v["expires_at_ms"] < now]
    for k in expired:
        _WATCH_PAIR_CODES.pop(k, None)

    code = f"{secrets.randbelow(900000) + 100000}"
    _WATCH_PAIR_CODES[code] = {
        "expires_at_ms": now + 600_000,
        "access_token": None,
        "server_url": None,
    }
    return WatchPairInitResponse(code=code, expires_in=600)


_PAIR_POLL_FAILURES: dict[str, list[float]] = {}


@router.get("/watch/pair/poll/{code}", response_model=WatchPairPollResponse)
async def poll_watch_pairing(code: str, request: Request) -> WatchPairPollResponse:
    """Poll the status of a 6-digit watch pairing code with rate-limiting against enumeration."""
    client_ip = request.client.host if request.client else "unknown"
    now_sec = time.time()
    failures = [t for t in _PAIR_POLL_FAILURES.get(client_ip, []) if now_sec - t < 60.0]
    if len(failures) >= 10:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed pairing attempts. Please slow down.",
        )

    entry = _WATCH_PAIR_CODES.get(code.strip())
    if entry is None or entry["expires_at_ms"] < now_ms():
        _WATCH_PAIR_CODES.pop(code.strip(), None)
        failures.append(now_sec)
        _PAIR_POLL_FAILURES[client_ip] = failures
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Pairing code expired or invalid",
        )
    if entry["access_token"]:
        tok = entry["access_token"]
        srv = entry["server_url"]
        _WATCH_PAIR_CODES.pop(code.strip(), None)
        return WatchPairPollResponse(status="approved", access_token=tok, server_url=srv)
    return WatchPairPollResponse(status="pending")


@router.post("/watch/pair/approve", response_model=dict[str, str])
async def approve_watch_pairing(
    payload: WatchPairApproveRequest,
    request: Request,
    auth: AuthContext = Depends(get_auth_context),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """Approve a 6-digit watch pairing code and issue a scoped wearable PAT."""
    code = payload.code.strip()
    entry = _WATCH_PAIR_CODES.get(code)
    if entry is None or entry["expires_at_ms"] < now_ms():
        _WATCH_PAIR_CODES.pop(code, None)
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Pairing code expired or not found",
        )

    raw_pat, prefix, token_hash = generate_api_token()
    now = now_ms()
    api_token = ApiToken(
        user_id=auth.user_id,
        name=f"Wear OS ({payload.device_name[:40]})",
        token_prefix=prefix,
        token_hash=token_hash,
        scopes=[
            "telemetry:write",
            "telemetry:read",
            "data:heart_rate:write",
            "data:heart_rate:read",
            "data:battery_level:write",
            "data:battery_level:read",
        ],
        expires_at=now + (365 * 86400 * 1000),
        is_revoked=False,
        created_at=now,
    )
    db.add(api_token)
    await db.commit()

    origin = f"{request.url.scheme}://{request.url.netloc}"
    entry["access_token"] = raw_pat
    entry["server_url"] = origin
    return {"status": "approved", "code": code}


@router.get(
    "/data/heart_rate/latest",
    response_model=HeartRateLatestResponse,
    responses={
        200: {"description": "Latest heart rate reading"},
        412: {"description": "User has no heart rate data recorded yet"},
        422: {"description": "Unsupported response_mode"},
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
    if response_mode not in ("json", "text_plain_only_heart_rate"):
        raise HTTPException(
            status_code=422,
            detail={"error_code": "6004", "error_message": "error_invalid_response_mode"},
        )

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


@router.get(
    "/data/battery_level/latest",
    response_model=BatteryLevelLatestResponse,
    responses={
        200: {"description": "Latest device battery level"},
        412: {"description": "User has no battery level data recorded yet"},
        422: {"description": "Unsupported response_mode"},
    },
)
async def read_latest_battery_level(
    response_mode: str = Query(
        default="json",
        description="Response format: 'json' or 'text_plain_only_heart_rate'",
    ),
    auth: AuthContext = Depends(require_scope("data:battery_level:read")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Read the latest recorded battery level of the measuring device."""
    if response_mode not in ("json", "text_plain_only_heart_rate"):
        raise HTTPException(
            status_code=422,
            detail={"error_code": "6004", "error_message": "error_invalid_response_mode"},
        )

    sample = await HeartRateService.get_latest_battery(auth.user_id, db=db)
    if sample is None:
        raise HTTPException(
            status_code=status.HTTP_412_PRECONDITION_FAILED,
            detail="User doesn't have any battery level data",
        )

    if response_mode == "text_plain_only_heart_rate":
        return PlainTextResponse(
            content=str(sample.data.battery_level.percent),
            media_type="text/plain; charset=UTF-8",
        )

    return Response(
        content=sample.model_dump_json(),
        media_type="application/json",
    )


@router.get("/statistics", response_model=HeartRateStatisticsResponse)
async def read_heart_rate_statistics(
    time_range: str = Query(default="24h", description="Time range: 24h, 7d, or 30d"),
    auth: AuthContext = Depends(require_scope("data:statistics:read")),
    db: AsyncSession = Depends(get_db),
) -> HeartRateStatisticsResponse:
    """Read aggregated heart rate statistics for the requested time window."""
    return await HeartRateService.get_statistics(auth.user_id, time_range, db)


@router.get("/statistics/daily", response_model=DailyHeartRateHistoryResponse)
async def read_daily_heart_rate_history(
    days: int = Query(
        default=90,
        ge=0,
        le=3650,
        description="Trailing calendar days to aggregate (0 for all history)",
    ),
    auth: AuthContext = Depends(require_scope("data:statistics:read")),
    db: AsyncSession = Depends(get_db),
) -> DailyHeartRateHistoryResponse:
    """Read per-day aggregated heart rate & zone statistics for analytics charts."""
    return await HeartRateService.get_daily_history(auth.user_id, None if days == 0 else days, db)


@router.post("/data/ingestion_pause", response_model=IngestionPausePayload)
async def create_ingestion_pause(
    payload: IngestionPauseRequest = Body(default_factory=IngestionPauseRequest),
    auth: AuthContext = Depends(require_scope("data:ingestion_pause:write")),
) -> IngestionPausePayload:
    """Pause accepting telemetry data for the user for the specified duration."""
    return await HeartRateService.set_ingestion_pause(auth.user_id, payload.duration_seconds)


@router.delete("/data/ingestion_pause", response_model=dict[str, str])
async def delete_ingestion_pause(
    auth: AuthContext = Depends(require_scope("data:ingestion_pause:write")),
) -> dict[str, str]:
    """Resume telemetry data ingestion immediately."""
    await HeartRateService.clear_ingestion_pause(auth.user_id)
    return {"status": "ok"}


@router.post("/data/session_bridge/start", response_model=SessionBridgeStatusResponse)
async def start_session_bridge(
    payload: SessionBridgeStartRequest,
    auth: AuthContext = Depends(require_scope("data:heart_rate:write")),
) -> SessionBridgeStatusResponse:
    """Start a persistent downstream session bridge by Session ID."""
    return await HeartRateService.start_session_bridge(
        user_id=auth.user_id,
        raw_session_id=payload.session_id,
    )


@router.post("/data/session_bridge/stop", response_model=SessionBridgeStatusResponse)
async def stop_session_bridge(
    auth: AuthContext = Depends(require_scope("data:heart_rate:write")),
) -> SessionBridgeStatusResponse:
    """Stop the active downstream session bridge for the authenticated user."""
    return await HeartRateService.stop_session_bridge(auth.user_id)


@router.get("/data/session_bridge/status", response_model=SessionBridgeStatusResponse)
async def get_session_bridge_status(
    auth: AuthContext = Depends(require_scope("data:heart_rate:read")),
) -> SessionBridgeStatusResponse:
    """Read the current connection status of the downstream session bridge."""
    return HeartRateService.get_session_bridge_status(auth.user_id)


@router.get("/widgets", response_model=WidgetListResponse)
async def list_widgets(
    auth: AuthContext = Depends(require_scope("widgets:read")),
    db: AsyncSession = Depends(get_db),
) -> WidgetListResponse:
    """List all broadcast widgets configured by the authenticated user."""
    widgets = await HeartRateService.list_widgets(auth.user_id, db)
    return WidgetListResponse(widgets=widgets)


@router.post("/widgets", response_model=WidgetSingleResponse, status_code=status.HTTP_200_OK)
async def create_widget(
    payload: WidgetCreateRequest,
    auth: AuthContext = Depends(require_scope("widgets:update")),
    db: AsyncSession = Depends(get_db),
) -> WidgetSingleResponse:
    """Create a new broadcast overlay widget."""
    widget = await HeartRateService.create_widget(auth.user_id, payload, db)
    return WidgetSingleResponse(widget=widget)


@router.post("/widgets/{widget_id}", response_model=WidgetSingleResponse)
async def update_widget(
    widget_id: str,
    payload: WidgetUpdateRequest,
    auth: AuthContext = Depends(require_scope("widgets:update")),
    db: AsyncSession = Depends(get_db),
) -> WidgetSingleResponse:
    """Update an existing broadcast overlay widget's configuration."""
    widget = await HeartRateService.update_widget(auth.user_id, widget_id, payload, db)
    return WidgetSingleResponse(widget=widget)


@router.delete("/widgets/{widget_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_widget(
    widget_id: str,
    auth: AuthContext = Depends(require_scope("widgets:update")),
    db: AsyncSession = Depends(get_db),
) -> None:
    """Delete a broadcast overlay widget."""
    deleted = await HeartRateService.delete_widget(auth.user_id, widget_id, db)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Widget not found")


@router.get("/widgets/public/{widget_id}", response_model=PublicWidgetOverlayResponse)
async def get_public_widget_overlay(
    widget_id: str,
    db: AsyncSession = Depends(get_db),
) -> PublicWidgetOverlayResponse:
    """Public read-only endpoint for OBS Browser Source overlay rendering."""
    found = await HeartRateService.get_widget_by_id(widget_id, db)
    if found is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Widget not found")
    widget_schema, owner_user_id = found
    latest_hr = await HeartRateService.get_latest_sample(owner_user_id, db=db)
    latest_bat = await HeartRateService.get_latest_battery(owner_user_id, db=db)
    return PublicWidgetOverlayResponse(
        widget=widget_schema,
        latest_heart_rate=latest_hr.data.heart_rate if latest_hr else None,
        latest_battery_percent=latest_bat.data.battery_level.percent if latest_bat else None,
        measured_at=latest_hr.measured_at if latest_hr else None,
    )


async def _resolve_ws_auth(
    websocket: WebSocket,
    access_token: str | None,
    widget_id: str | None,
    db: AsyncSession,
) -> AuthContext | None:
    if widget_id:
        found = await HeartRateService.get_widget_by_id(widget_id, db)
        if found is None:
            return None
        _, owner_user_id = found
        return AuthContext(
            user_id=owner_user_id,
            scopes=["data:heart_rate:read", "data:battery_level:read", "data:ingestion_pause:read"],
            auth_method="api_token",
        )

    raw_token = access_token
    if not raw_token:
        auth_header = websocket.headers.get("authorization")
        if auth_header and auth_header.startswith("Bearer "):
            raw_token = auth_header.removeprefix("Bearer ").strip()
    if not raw_token:
        protocol_header = websocket.headers.get("sec-websocket-protocol")
        if protocol_header:
            raw_token = protocol_header.split(",")[0].strip()

    if not raw_token:
        return None

    try:
        return await authenticate_token_string(raw_token, db)
    except HTTPException:
        return None


@router.websocket("/data/real_time")
async def stream_real_time_heart_rate(
    websocket: WebSocket,
    access_token: str | None = Query(default=None),
    widget_id: str | None = Query(default=None),
    response_mode: str = Query(default="json"),
    types: str | None = Query(default=None),
) -> None:
    """Live v1 WebSocket stream of heart rate telemetry (supports read and write)."""
    if types is not None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    factory = get_session_factory()
    async with factory() as auth_db:
        auth = await _resolve_ws_auth(websocket, access_token, widget_id, auth_db)
    if auth is None or (
        not auth.has_scope("data:heart_rate:read") and not auth.has_scope("data:heart_rate:write")
    ):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    is_subscriber = False
    if auth.has_scope("data:heart_rate:read"):
        registered = await HeartRateService.register_subscriber(
            auth.user_id, websocket, response_mode
        )
        if not registered:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
        is_subscriber = True

    await websocket.accept()

    try:
        while True:
            raw_msg = await websocket.receive_text()
            if auth.has_scope("data:heart_rate:write") and raw_msg.strip().startswith("{"):
                try:
                    parsed = json.loads(raw_msg)
                    data_obj = parsed.get("data") if isinstance(parsed, dict) else None
                    if isinstance(data_obj, dict):
                        hr = data_obj.get("heart_rate")
                        bat = (
                            data_obj.get("battery")
                            if data_obj.get("battery") is not None
                            else data_obj.get("battery_level")
                        )
                        bat_pct = bat.get("percent") if isinstance(bat, dict) else bat
                        ts = parsed.get("measured_at")
                        measured_ms = _parse_measured_at_ms(ts)
                        hr_int = round(hr) if isinstance(hr, (int, float)) else None
                        bat_int = round(bat_pct) if isinstance(bat_pct, (int, float)) else None
                        async with factory() as write_db:
                            await HeartRateService.record_telemetry(
                                user_id=auth.user_id,
                                heart_rate=hr_int,
                                battery_percent=bat_int,
                                measured_at=measured_ms,
                                db=write_db,
                            )
                        await websocket.send_json(
                            {
                                "status": "ok",
                                "received_at": measured_ms,
                                "heart_rate": hr_int,
                            }
                        )
                except (ValueError, TypeError):
                    pass
    except WebSocketDisconnect:
        pass
    finally:
        if is_subscriber:
            await HeartRateService.unregister_subscriber(auth.user_id, websocket)


async def stream_real_time_v2(
    websocket: WebSocket,
    access_token: str | None = Query(default=None),
    widget_id: str | None = Query(default=None),
    types: str = Query(default="heart_rate"),
) -> None:
    """Live v2 WebSocket stream emitting typed heart_rate, battery_level, and ingestion_pause."""
    factory = get_session_factory()
    async with factory() as auth_db:
        auth = await _resolve_ws_auth(websocket, access_token, widget_id, auth_db)
    if auth is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    requested_types = {t.strip() for t in types.split(",") if t.strip()}
    if not requested_types:
        requested_types = {"heart_rate"}

    type_Required_Scope = {
        "heart_rate": "data:heart_rate:read",
        "battery_level": "data:battery_level:read",
        "ingestion_pause": "data:heart_rate:read",
    }
    valid_types: set[str] = set()
    for t in requested_types:
        req_scope = type_Required_Scope.get(t)
        if req_scope is not None:
            if not auth.has_scope(req_scope):
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                return
            valid_types.add(t)

    registered = await HeartRateService.register_v2_subscriber(auth.user_id, websocket, valid_types)
    if not registered:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await websocket.accept()

    # If an ingestion pause is currently active, immediately deliver it upon connection
    if "ingestion_pause" in valid_types:
        active_pause = HeartRateService.get_active_pause(auth.user_id)
        if active_pause is not None:
            await websocket.send_json(
                {
                    "type": "ingestion_pause",
                    "timestamp": active_pause.started_at,
                    "ingestionPause": active_pause.model_dump(),
                }
            )

    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        await HeartRateService.unregister_v2_subscriber(auth.user_id, websocket)


@router.get("/token/validate", response_model=TokenValidationResponse)
async def validate_token(
    request: Request,
    auth: AuthContext = Depends(get_auth_context),
) -> TokenValidationResponse:
    """Validate token and return its client_id, scopes, remaining lifetime, and profile_id."""
    auth_header = request.headers.get("authorization")
    raw_token = ""
    if auth_header and auth_header.startswith("Bearer "):
        raw_token = auth_header.removeprefix("Bearer ").strip()
    elif "access_token" in request.query_params:
        raw_token = request.query_params["access_token"]

    if raw_token.startswith(API_TOKEN_PREFIX):
        expires_in = 31536000
        client_id = auth.token_id or "pawsitive-api-client"
        if auth.expires_at is not None:
            expires_in = max(0, int((auth.expires_at - now_ms()) / 1000))
        return TokenValidationResponse(
            token=raw_token,
            client_id=client_id,
            expires_in=expires_in,
            profile_id=auth.user_id,
            scopes=auth.scopes,
        )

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
    auth: AuthContext = Depends(require_scope("profile:read")),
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


def _parse_oauth_scopes(raw_scope: str) -> list[str]:
    parts = [p.strip() for p in raw_scope.replace(",", " ").split() if p.strip()]
    valid = [p for p in parts if p in VALID_API_SCOPES]
    if not valid:
        return [
            "data:heart_rate:read",
            "data:heart_rate:write",
            "data:battery_level:read",
            "data:battery_level:write",
            "data:statistics:read",
            "profile:read",
            "widgets:read",
            "widgets:update",
        ]
    return valid


@router.get("/oauth2/authorize", response_model=None)
async def oauth2_authorize_endpoint(
    request: Request,
    response_type: str = Query(default="token"),
    client_id: str = Query(default="telemetry-client"),
    redirect_uri: str = Query(default="http://localhost:7385/"),
    scope: str = Query(default="data:heart_rate:read data:statistics:read"),
    state: str = Query(default=""),
    access_token: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """OAuth2 authorization endpoint supporting token and code grants."""
    if response_type not in ("token", "code"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported response_type. Expected 'token' or 'code'.",
        )

    raw_token = access_token
    if not raw_token:
        auth_header = request.headers.get("authorization")
        if auth_header and auth_header.startswith("Bearer "):
            raw_token = auth_header.removeprefix("Bearer ").strip()

    parsed_redirect = urlparse(redirect_uri)
    allowed_hosts = {"localhost", "127.0.0.1", "0.0.0.0", "app.enzomtp.party", "auth.enzomtp.party"}
    if (
        not parsed_redirect.scheme
        or parsed_redirect.scheme not in ("http", "https")
        or not parsed_redirect.netloc
        or parsed_redirect.hostname not in allowed_hosts
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or unauthorized redirect_uri domain.",
        )

    requested_scopes = _parse_oauth_scopes(scope)
    granted_scopes = requested_scopes

    if raw_token:
        auth = await authenticate_token_string(raw_token, db)
        now = now_ms()

        # Intersect requested scopes with caller's permitted scopes (prevent privilege escalation)
        granted_scopes = [s for s in requested_scopes if auth.has_scope(s) and s != "*"]
        if not granted_scopes:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No permitted scopes were granted from the requested set.",
            )

        if response_type == "token":
            raw_pat, prefix, token_hash = generate_api_token()
            expires_at = now + (3600 * 1000)  # 1 hour short-lived TTL
            api_token = ApiToken(
                user_id=auth.user_id,
                name=f"OAuth2 ({client_id[:32]})",
                token_prefix=prefix,
                token_hash=token_hash,
                scopes=granted_scopes,
                expires_at=expires_at,
                is_revoked=False,
                created_at=now,
            )
            db.add(api_token)
            await db.commit()

            fragment_params: dict[str, str] = {
                "access_token": raw_pat,
                "token_type": "bearer",
                "expires_in": "3600",
            }
            if state:
                fragment_params["state"] = state
            return RedirectResponse(
                url=f"{redirect_uri}#{urlencode(fragment_params)}",
                status_code=status.HTTP_302_FOUND,
            )

        # response_type == "code": create single-use authorization code
        settings = get_settings()
        jti = uuid.uuid4().hex
        now_sec = int(time.time())
        code_payload: dict[str, Any] = {
            "sub": auth.user_id,
            "jti": jti,
            "type": "oauth_code",
            "scopes": granted_scopes,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "iat": now_sec,
            "exp": now_sec + 600,
        }
        encoded_code = jwt.encode(
            code_payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm
        )
        code_record = RefreshToken(
            user_id=auth.user_id,
            jti=jti,
            expires_at=(now_sec + 600) * 1000,
            is_revoked=False,
            created_at=now,
        )
        db.add(code_record)
        await db.commit()

        query_params: dict[str, str] = {"code": encoded_code}
        if state:
            query_params["state"] = state
        sep = "&" if "?" in redirect_uri else "?"
        return RedirectResponse(
            url=f"{redirect_uri}{sep}{urlencode(query_params)}",
            status_code=status.HTTP_302_FOUND,
        )

    # Interactive browser consent screen that uses the active web session or PAT input
    safe_client = html.escape(client_id)
    safe_redirect = html.escape(redirect_uri)
    safe_scopes = ", ".join(html.escape(s) for s in granted_scopes)
    consent_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize Application — Pawsitive</title>
  <style>
    :root {{
      color-scheme: dark light;
      --bg: #0f1419;
      --card: #182026;
      --text: #e6edf3;
      --muted: #8b949e;
      --primary: #58a6ff;
      --border: #30363d;
    }}
    body {{
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      background: var(--bg);
      color: var(--text);
      font-family: system-ui, -apple-system, sans-serif;
      padding: 16px;
    }}
    .card {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 20px;
      max-width: 440px;
      width: 100%;
      padding: 28px;
      box-sizing: border-box;
      box-shadow: 0 12px 32px rgba(0,0,0,0.35);
    }}
    h1 {{ margin: 0 0 8px; font-size: 20px; }}
    p {{ margin: 0 0 16px; color: var(--muted); font-size: 14px; line-height: 1.5; }}
    .meta {{
      background: rgba(255,255,255,0.04);
      border-radius: 12px;
      padding: 12px 14px;
      margin-bottom: 18px;
      font-size: 13px;
    }}
    .meta div {{ margin-bottom: 6px; word-break: break-all; }}
    .meta div:last-child {{ margin-bottom: 0; }}
    input {{
      width: 100%;
      box-sizing: border-box;
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      margin-bottom: 14px;
      font-size: 14px;
    }}
    button {{
      width: 100%;
      padding: 12px;
      border: none;
      border-radius: 999px;
      background: var(--primary);
      color: #051626;
      font-weight: 700;
      font-size: 14px;
      cursor: pointer;
    }}
    .err {{ color: #ff7b72; font-size: 13px; margin-top: 10px; display: none; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorize Telemetry Access</h1>
    <p>An external integration is requesting access to your live biometric stream.</p>
    <div class="meta">
      <div><strong>Client ID:</strong> {safe_client}</div>
      <div><strong>Redirect URI:</strong> {safe_redirect}</div>
      <div><strong>Scopes:</strong> {safe_scopes}</div>
    </div>
    <input id="tokenInput" type="password" placeholder="Session Token or paw_pat_... token" />
    <button id="authBtn" type="button">Authorize Integration</button>
    <div id="errBox" class="err">Please sign in to the dashboard first or paste a valid token.</div>
  </div>
  <script>
    (function() {{
      var stored = localStorage.getItem('pawsitive_access_token')
        || sessionStorage.getItem('hp_hr_token')
        || '';
      var input = document.getElementById('tokenInput');
      if (stored) {{
        input.value = stored;
      }}
      document.getElementById('authBtn').addEventListener('click', function() {{
        var tok = input.value.trim();
        if (!tok) {{
          document.getElementById('errBox').style.display = 'block';
          return;
        }}
        var url = new URL(window.location.href);
        url.searchParams.set('access_token', tok);
        window.location.replace(url.toString());
      }});
    }})();
  </script>
</body>
</html>"""
    return HTMLResponse(content=consent_html, status_code=status.HTTP_200_OK)


@router.post("/oauth2/token")
async def oauth2_token_endpoint(
    grant_type: str | None = Form(default=None),
    code: str | None = Form(default=None),
    refresh_token: str | None = Form(default=None),
    client_id: str | None = Form(default=None),
    payload: dict[str, Any] | None = Body(default=None),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """OAuth2 Token Exchange Endpoint supporting authorization_code and refresh_token grants."""
    resolved_grant = grant_type or (payload.get("grant_type") if isinstance(payload, dict) else "")
    resolved_code = code or (payload.get("code") if isinstance(payload, dict) else None)
    resolved_refresh = refresh_token or (
        payload.get("refresh_token") if isinstance(payload, dict) else None
    )
    resolved_client = (
        client_id
        or (payload.get("client_id") if isinstance(payload, dict) else None)
        or "oauth2-client"
    )

    if resolved_grant == "authorization_code":
        if not resolved_code:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing authorization code",
            )
        try:
            decoded = decode_jwt_token(resolved_code)
        except jwt.PyJWTError as err:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or expired authorization code",
            ) from err

        if decoded.get("type") != "oauth_code":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid authorization code type",
            )

        jti = str(decoded.get("jti", ""))
        user_id = str(decoded.get("sub", ""))
        stmt = select(RefreshToken).where(RefreshToken.jti == jti)
        stored_code = (await db.execute(stmt)).scalar_one_or_none()
        if stored_code is None or stored_code.is_revoked or stored_code.expires_at < now_ms():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Authorization code has already been used or expired",
            )

        # Mark code as consumed (single-use)
        stored_code.is_revoked = True
        stored_code.revoked_at = now_ms()

        raw_scopes = decoded.get("scopes")
        scopes = (
            [str(s) for s in raw_scopes]
            if isinstance(raw_scopes, list)
            else _parse_oauth_scopes("")
        )
        raw_pat, prefix, token_hash = generate_api_token()
        now = now_ms()
        api_token = ApiToken(
            user_id=user_id,
            name=f"OAuth2 Code ({str(resolved_client)[:32]})",
            token_prefix=prefix,
            token_hash=token_hash,
            scopes=scopes,
            expires_at=now + (365 * 86400 * 1000),
            is_revoked=False,
            created_at=now,
        )
        db.add(api_token)

        new_refresh, refresh_jti, refresh_exp_ms = create_refresh_token(subject=user_id)
        db_refresh = RefreshToken(
            user_id=user_id,
            jti=refresh_jti,
            expires_at=refresh_exp_ms,
            is_revoked=False,
            created_at=now,
        )
        db.add(db_refresh)
        await db.commit()

        return {
            "access_token": raw_pat,
            "refresh_token": new_refresh,
            "expires_in": 31536000,
            "token_type": "bearer",
        }

    if resolved_grant == "refresh_token":
        if not resolved_refresh:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing refresh_token",
            )
        rotated = await AuthService.refresh_user_tokens(db=db, refresh_token=resolved_refresh)
        return {
            "access_token": rotated.access_token,
            "refresh_token": rotated.refresh_token,
            "expires_in": rotated.expires_in,
            "token_type": "bearer",
        }

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail=f"Unsupported grant_type: '{resolved_grant}'",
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
            invalidate_api_token_cache(token_hash)
        return {"status": "ok"}

    try:
        decoded = decode_jwt_token(raw_token)
        jti = decoded.get("jti")
        sub = decoded.get("sub")
        if auth_ctx and sub and auth_ctx.user_id != str(sub):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot revoke token belonging to another user",
            )
        if jti:
            stmt = select(RefreshToken).where(RefreshToken.jti == jti)
            rt_row = (await db.execute(stmt)).scalar_one_or_none()
            if rt_row is not None:
                rt_row.is_revoked = True
                rt_row.revoked_at = now_ms()
                await db.commit()
    except (jwt.PyJWTError, ValueError):
        pass

    return {"status": "ok"}
