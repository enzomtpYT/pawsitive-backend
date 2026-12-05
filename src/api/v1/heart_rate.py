import base64
import hashlib
import hmac
import html
import json
import secrets
import time
from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlencode

import jwt
from fastapi import (
    APIRouter,
    Body,
    Depends,
    Form,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.deps import (
    ACCESS_COOKIE_NAME,
    AuthContext,
    TelemetryHTTPException,
    authenticate_token_string,
    get_db,
    get_telemetry_auth_context,
    require_telemetry_scope,
    require_token_minting_permission,
)
from src.core.config import get_settings
from src.core.database import get_session_factory
from src.core.security import (
    API_TOKEN_PREFIX,
    DEFAULT_SCOPES,
    create_consent_csrf_token,
    create_device_csrf_token,
    create_oauth2_consent_session_token,
    decode_jwt_token,
    now_ms,
)
from src.models.user import User
from src.schemas.heart_rate import (
    BatchTelemetryRequest,
    BatchTelemetryResponse,
    BatteryLevelLatestResponse,
    DailyHeartRateHistoryResponse,
    HeartRateLatestResponse,
    HeartRateStatisticsResponse,
    HeartRateWriteRequest,
    IngestionPausePayload,
    IngestionPauseRequest,
    IntradayHeartRateResponse,
    ProfileResponse,
    PublicWidgetOverlayResponse,
    SessionBridgeStartRequest,
    SessionBridgeStatusResponse,
    TokenValidationResponse,
    WatchPairApproveRequest,
    WatchPairInitResponse,
    WatchPairPollRequest,
    WatchPairPollResponse,
    WidgetCreateRequest,
    WidgetListResponse,
    WidgetSingleResponse,
    WidgetUpdateRequest,
)
from src.services.auth_service import VALID_API_SCOPES, AuthService
from src.services.heart_rate_service import HeartRateService, validate_hrv_fields
from src.services.rate_limit_service import get_client_ip, rate_limit_ip

router = APIRouter(tags=["Telemetry & Heart Rate"])

_CONSENT_CSRF_COOKIE = "pawsitive_oauth2_csrf"
_DEVICE_CSRF_COOKIE = "pawsitive_oauth2_device_csrf"
_OAUTH2_SESSION_COOKIE = "pawsitive_oauth2_session"
_DEVICE_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"

_WATCH_PAIR_SCOPES = [
    "telemetry:write",
    "telemetry:read",
    "data:heart_rate:write",
    "data:heart_rate:read",
    "data:battery_level:write",
    "data:battery_level:read",
]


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
    auth: AuthContext = Depends(get_telemetry_auth_context),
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
        raise TelemetryHTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="error_invalid_write_request",
            error_code="6007",
            error_message="error_invalid_write_request",
        )

    if raw_hr is not None and not auth.has_scope("data:heart_rate:write"):
        raise TelemetryHTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing required token scope: 'data:heart_rate:write'",
            error_code="7011",
            error_message="error_invalid_scope",
        )

    if raw_bat is not None and not auth.has_scope("data:battery_level:write"):
        raise TelemetryHTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing required token scope: 'data:battery_level:write'",
            error_code="7011",
            error_message="error_invalid_scope",
        )

    hr_val = round(raw_hr) if raw_hr is not None else None
    if hr_val is not None and not (1 <= hr_val <= 300):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="heart_rate must be between 1 and 300 BPM",
        )

    bat_val: int | None = None
    if isinstance(raw_bat, (int, float)):
        bat_val = round(raw_bat)
    elif isinstance(raw_bat, dict):
        pct = raw_bat.get("percent")
        if isinstance(pct, (int, float)):
            bat_val = round(pct)

    raw_rr = (
        payload.data.rr_intervals_ms
        if payload.data.rr_intervals_ms is not None
        else payload.rr_intervals_ms
    )
    raw_hrv = payload.data.hrv_rmssd if payload.data.hrv_rmssd is not None else payload.hrv_rmssd
    clean_rr, resolved_hrv, hrv_valid = validate_hrv_fields(raw_rr, raw_hrv)
    if not hrv_valid:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid HRV/RR-interval values (RR: 250..2500ms max 120; RMSSD: 1..300ms)",
        )

    measured_ms = _parse_measured_at_ms(payload.measured_at)

    await HeartRateService.record_telemetry(
        user_id=auth.user_id,
        heart_rate=hr_val,
        battery_percent=bat_val,
        measured_at=measured_ms,
        db=db,
        rr_intervals_ms=clean_rr,
        hrv_rmssd=resolved_hrv,
    )
    return {"status": "ok"}


@router.post("/data/batch", response_model=BatchTelemetryResponse)
async def write_heart_rate_batch(
    payload: BatchTelemetryRequest,
    auth: AuthContext = Depends(get_telemetry_auth_context),
    db: AsyncSession = Depends(get_db),
) -> BatchTelemetryResponse:
    """Bulk-ingest up to 500 wearable heart-rate / battery / HRV samples in one request."""
    parsed_items: list[tuple[int, int | None, int | None, list[float] | None, float | None]] = []
    needs_hr_scope = False
    needs_bat_scope = False

    for item in payload.samples:
        if item.data is not None:
            raw_hr = item.data.heart_rate
            raw_bat = (
                item.data.battery_level
                if item.data.battery_level is not None
                else item.data.battery
            )
            raw_rr = (
                item.data.rr_intervals_ms
                if item.data.rr_intervals_ms is not None
                else item.rr_intervals_ms
            )
            raw_hrv = item.data.hrv_rmssd if item.data.hrv_rmssd is not None else item.hrv_rmssd
        else:
            raw_hr = item.heart_rate if item.heart_rate is not None else item.bpm
            raw_bat = (
                item.battery_level
                if item.battery_level is not None
                else (item.battery_percent if item.battery_percent is not None else item.battery)
            )
            raw_rr = item.rr_intervals_ms
            raw_hrv = item.hrv_rmssd

        hr_val = round(raw_hr) if isinstance(raw_hr, (int, float)) else None
        bat_val: int | None = None
        if isinstance(raw_bat, (int, float)):
            bat_val = round(raw_bat)
        elif isinstance(raw_bat, dict):
            pct = raw_bat.get("percent")
            if isinstance(pct, (int, float)):
                bat_val = round(pct)

        if hr_val is not None:
            needs_hr_scope = True
        if bat_val is not None:
            needs_bat_scope = True

        parsed_items.append(
            (_parse_measured_at_ms(item.measured_at), hr_val, bat_val, raw_rr, raw_hrv)
        )

    if needs_hr_scope and not auth.has_scope("data:heart_rate:write"):
        raise TelemetryHTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing required token scope: 'data:heart_rate:write'",
            error_code="7011",
            error_message="error_invalid_scope",
        )
    if needs_bat_scope and not auth.has_scope("data:battery_level:write"):
        raise TelemetryHTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing required token scope: 'data:battery_level:write'",
            error_code="7011",
            error_message="error_invalid_scope",
        )

    accepted, rejected = await HeartRateService.record_batch_telemetry(
        user_id=auth.user_id,
        items=parsed_items,
        db=db,
    )
    return BatchTelemetryResponse(status="ok", accepted=accepted, rejected=rejected)


@router.get(
    "/data/heart_rate",
    response_model=IntradayHeartRateResponse,
    dependencies=[Depends(rate_limit_ip("hr_intraday", limit=120, window_seconds=60))],
)
async def read_intraday_heart_rate(
    from_ms: int | None = Query(default=None, alias="from", ge=0),
    to_ms: int | None = Query(default=None, alias="to", ge=0),
    bucket: str = Query(default="5m", description="Aggregation bucket: 1m, 5m, or 1h"),
    auth: AuthContext = Depends(require_telemetry_scope("data:statistics:read")),
    db: AsyncSession = Depends(get_db),
) -> IntradayHeartRateResponse:
    """Read bucketed intraday heart-rate series (min/avg/max/count per 1m, 5m, or 1h)."""
    return await HeartRateService.get_intraday_history(
        user_id=auth.user_id,
        from_ms=from_ms,
        to_ms=to_ms,
        bucket=bucket,
        db=db,
    )


@router.post("/watch/pair/init", response_model=WatchPairInitResponse)
async def init_watch_pairing(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> WatchPairInitResponse:
    """Generate a DB-backed 6-digit pairing code + RFC 8628 device_secret for Wear OS."""
    response.headers["Cache-Control"] = "no-store"
    return await HeartRateService.init_watch_pairing(db=db, client_ip=get_client_ip(request))


@router.post("/watch/pair/poll", response_model=WatchPairPollResponse)
async def poll_watch_pairing_post(
    payload: WatchPairPollRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> WatchPairPollResponse:
    """RFC 8628-bound watch pairing status poll requiring {code, device_secret}."""
    response.headers["Cache-Control"] = "no-store"
    return await HeartRateService.poll_watch_pairing(
        db=db,
        code=payload.code,
        device_secret=payload.device_secret,
        client_ip=get_client_ip(request),
    )


@router.get("/watch/pair/poll/{code}", response_model=WatchPairPollResponse)
async def poll_watch_pairing(
    code: str,
    request: Request,
    response: Response,
    device_secret: str | None = Query(default=None),
    x_device_secret: str | None = Header(default=None, alias="X-Device-Secret"),
    db: AsyncSession = Depends(get_db),
) -> WatchPairPollResponse:
    """Legacy poll path hardened to require matching device_secret via header or query."""
    response.headers["Cache-Control"] = "no-store"
    return await HeartRateService.poll_watch_pairing(
        db=db,
        code=code,
        device_secret=x_device_secret or device_secret,
        client_ip=get_client_ip(request),
    )


@router.post("/watch/pair/approve", response_model=dict[str, str])
async def approve_watch_pairing(
    payload: WatchPairApproveRequest,
    request: Request,
    response: Response,
    auth: AuthContext = Depends(require_token_minting_permission),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """Approve a 6-digit watch pairing code and issue a scoped wearable PAT."""
    if not auth.is_interactive_jwt and "*" not in auth.scopes:
        for req_scope in _WATCH_PAIR_SCOPES:
            if not auth.has_scope(req_scope):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Cannot mint wearable scope '{req_scope}' not held by caller token",
                )

    origin = f"{request.url.scheme}://{request.url.netloc}"
    response.headers["Cache-Control"] = "no-store"
    return await HeartRateService.approve_watch_pairing(
        db=db,
        user_id=auth.user_id,
        code=payload.code,
        device_name=payload.device_name,
        origin=origin,
        scopes=_WATCH_PAIR_SCOPES,
    )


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
    auth: AuthContext = Depends(require_telemetry_scope("data:heart_rate:read")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Read the latest recorded heart rate reading for the authenticated user."""
    if response_mode not in ("json", "text_plain_only_heart_rate"):
        raise TelemetryHTTPException(
            status_code=422,
            detail="error_invalid_response_mode",
            error_code="6004",
            error_message="error_invalid_response_mode",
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
    auth: AuthContext = Depends(require_telemetry_scope("data:battery_level:read")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Read the latest recorded battery level of the measuring device."""
    if response_mode not in ("json", "text_plain_only_heart_rate"):
        raise TelemetryHTTPException(
            status_code=422,
            detail="error_invalid_response_mode",
            error_code="6004",
            error_message="error_invalid_response_mode",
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


@router.get(
    "/statistics",
    response_model=HeartRateStatisticsResponse,
    dependencies=[Depends(rate_limit_ip("hr_stats", limit=120, window_seconds=60))],
)
async def read_heart_rate_statistics(
    time_range: str = Query(default="24h", description="Time range: 24h, 7d, or 30d"),
    auth: AuthContext = Depends(require_telemetry_scope("data:statistics:read")),
    db: AsyncSession = Depends(get_db),
) -> HeartRateStatisticsResponse:
    """Read aggregated heart rate statistics for the requested time window."""
    return await HeartRateService.get_statistics(auth.user_id, time_range, db)


@router.get(
    "/statistics/daily",
    response_model=DailyHeartRateHistoryResponse,
    dependencies=[Depends(rate_limit_ip("hr_stats_daily", limit=120, window_seconds=60))],
)
async def read_daily_heart_rate_history(
    days: int = Query(
        default=90,
        ge=0,
        le=3650,
        description="Trailing calendar days to aggregate (0 for all history)",
    ),
    auth: AuthContext = Depends(require_telemetry_scope("data:statistics:read")),
    db: AsyncSession = Depends(get_db),
) -> DailyHeartRateHistoryResponse:
    """Read per-day aggregated heart rate & zone statistics for analytics charts."""
    return await HeartRateService.get_daily_history(auth.user_id, None if days == 0 else days, db)


@router.post("/data/ingestion_pause", response_model=IngestionPausePayload)
async def create_ingestion_pause(
    payload: IngestionPauseRequest = Body(default_factory=IngestionPauseRequest),
    auth: AuthContext = Depends(require_telemetry_scope("data:ingestion_pause:write")),
    db: AsyncSession = Depends(get_db),
) -> IngestionPausePayload:
    """Pause accepting telemetry data for the user for the specified duration (DB-persisted)."""
    return await HeartRateService.set_ingestion_pause(auth.user_id, payload.duration_seconds, db=db)


@router.delete("/data/ingestion_pause", response_model=dict[str, str])
async def delete_ingestion_pause(
    auth: AuthContext = Depends(require_telemetry_scope("data:ingestion_pause:write")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """Resume telemetry data ingestion immediately."""
    await HeartRateService.clear_ingestion_pause(auth.user_id, db=db)
    return {"status": "ok"}


@router.post("/data/session_bridge/start", response_model=SessionBridgeStatusResponse)
async def start_session_bridge(
    payload: SessionBridgeStartRequest,
    auth: AuthContext = Depends(require_telemetry_scope("data:heart_rate:write")),
) -> SessionBridgeStatusResponse:
    """Start a persistent downstream session bridge by Session ID."""
    return await HeartRateService.start_session_bridge(
        user_id=auth.user_id,
        raw_session_id=payload.session_id,
    )


@router.post("/data/session_bridge/stop", response_model=SessionBridgeStatusResponse)
async def stop_session_bridge(
    auth: AuthContext = Depends(require_telemetry_scope("data:heart_rate:write")),
) -> SessionBridgeStatusResponse:
    """Stop the active downstream session bridge for the authenticated user."""
    return await HeartRateService.stop_session_bridge(auth.user_id)


@router.get("/data/session_bridge/status", response_model=SessionBridgeStatusResponse)
async def get_session_bridge_status(
    auth: AuthContext = Depends(require_telemetry_scope("data:heart_rate:read")),
) -> SessionBridgeStatusResponse:
    """Read the current connection status of the downstream session bridge."""
    return HeartRateService.get_session_bridge_status(auth.user_id)


@router.get("/widgets", response_model=WidgetListResponse)
async def list_widgets(
    auth: AuthContext = Depends(require_telemetry_scope("widgets:read")),
    db: AsyncSession = Depends(get_db),
) -> WidgetListResponse:
    """List all broadcast widgets configured by the authenticated user."""
    widgets = await HeartRateService.list_widgets(auth.user_id, db)
    return WidgetListResponse(widgets=widgets)


@router.post("/widgets", response_model=WidgetSingleResponse, status_code=status.HTTP_200_OK)
async def create_widget(
    payload: WidgetCreateRequest,
    auth: AuthContext = Depends(require_telemetry_scope("widgets:update")),
    db: AsyncSession = Depends(get_db),
) -> WidgetSingleResponse:
    """Create a new broadcast overlay widget."""
    widget = await HeartRateService.create_widget(auth.user_id, payload, db)
    return WidgetSingleResponse(widget=widget)


@router.post("/widgets/{widget_id}", response_model=WidgetSingleResponse)
@router.put("/widgets/{widget_id}", response_model=WidgetSingleResponse)
async def update_widget(
    widget_id: str,
    payload: WidgetUpdateRequest,
    auth: AuthContext = Depends(require_telemetry_scope("widgets:update")),
    db: AsyncSession = Depends(get_db),
) -> WidgetSingleResponse:
    """Update an existing broadcast overlay widget in-place (preserving widget_id)."""
    widget = await HeartRateService.update_widget(auth.user_id, widget_id, payload, db)
    return WidgetSingleResponse(widget=widget)


@router.post("/widgets/{widget_id}/rotate-token", response_model=WidgetSingleResponse)
async def rotate_widget_share_token(
    widget_id: str,
    response: Response,
    auth: AuthContext = Depends(require_telemetry_scope("widgets:update")),
    db: AsyncSession = Depends(get_db),
) -> WidgetSingleResponse:
    """Generate or rotate a revocable share_token required by public overlay URLs."""
    response.headers["Cache-Control"] = "no-store"
    widget = await HeartRateService.rotate_widget_token(auth.user_id, widget_id, db)
    return WidgetSingleResponse(widget=widget)


@router.delete("/widgets/{widget_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_widget(
    widget_id: str,
    auth: AuthContext = Depends(require_telemetry_scope("widgets:update")),
    db: AsyncSession = Depends(get_db),
) -> None:
    """Delete a broadcast overlay widget."""
    deleted = await HeartRateService.delete_widget(auth.user_id, widget_id, db)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Widget not found")


@router.get("/widgets/public/{widget_id}", response_model=PublicWidgetOverlayResponse)
async def get_public_widget_overlay(
    widget_id: str,
    token: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
) -> PublicWidgetOverlayResponse:
    """Public read-only endpoint for OBS Browser Source overlay rendering."""
    found = await HeartRateService.get_widget_by_id(widget_id, db)
    if found is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Widget not found")
    widget_schema, owner_user_id = found
    if not HeartRateService.verify_widget_share_token(widget_schema, token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing widget share token",
        )
    public_widget = widget_schema.model_copy(update={"share_token": None})
    latest_hr = await HeartRateService.get_latest_sample(owner_user_id, db=db)
    latest_bat = await HeartRateService.get_latest_battery(owner_user_id, db=db)
    return PublicWidgetOverlayResponse(
        widget=public_widget,
        latest_heart_rate=latest_hr.data.heart_rate if latest_hr else None,
        latest_battery_percent=latest_bat.data.battery_level.percent if latest_bat else None,
        measured_at=latest_hr.measured_at if latest_hr else None,
    )


async def _deny_websocket(
    websocket: WebSocket,
    *,
    status_code: int,
    error_code: str,
    error_message: str,
) -> None:
    """Send a pre-accept HTTP JSON denial response when supported by the ASGI server."""
    if "websocket.http.response" in websocket.scope.get("extensions", {}):
        await websocket.send_denial_response(
            JSONResponse(
                status_code=status_code,
                content={
                    "error_code": error_code,
                    "error_message": error_message,
                },
            )
        )
    else:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)


async def _resolve_ws_auth(
    websocket: WebSocket,
    access_token: str | None,
    widget_id: str | None,
    widget_token: str | None,
    db: AsyncSession,
) -> tuple[AuthContext | None, str | None, str, str]:
    if widget_id:
        found = await HeartRateService.get_widget_by_id(widget_id, db)
        if found is None:
            return None, None, "7005", "token_not_found"
        widget_schema, owner_user_id = found
        if not HeartRateService.verify_widget_share_token(widget_schema, widget_token):
            return None, None, "7005", "token_not_found"
        return (
            AuthContext(
                user_id=owner_user_id,
                scopes=[
                    "data:heart_rate:read",
                    "data:battery_level:read",
                    "data:ingestion_pause:read",
                ],
                auth_method="api_token",
                token_class="api_token",
            ),
            None,
            "",
            "",
        )

    raw_token = access_token
    chosen_subprotocol: str | None = None
    if not raw_token:
        auth_header = websocket.headers.get("authorization")
        if auth_header and auth_header.startswith("Bearer "):
            raw_token = auth_header.removeprefix("Bearer ").strip()
    if not raw_token:
        cookie_token = websocket.cookies.get(ACCESS_COOKIE_NAME)
        if cookie_token:
            raw_token = cookie_token.strip()
    if not raw_token:
        protocol_header = websocket.headers.get("sec-websocket-protocol")
        if protocol_header:
            first_proto = protocol_header.split(",")[0].strip()
            if first_proto:
                raw_token = first_proto
                chosen_subprotocol = first_proto

    if not raw_token:
        return None, None, "7005", "token_not_found"

    try:
        ctx = await authenticate_token_string(raw_token, db)
        return ctx, chosen_subprotocol, "", ""
    except TelemetryHTTPException as err:
        return None, None, err.error_code, err.error_message
    except HTTPException:
        return None, None, "7005", "token_not_found"


@router.websocket("/data/real_time")
async def stream_real_time_heart_rate(
    websocket: WebSocket,
    access_token: str | None = Query(default=None),
    widget_id: str | None = Query(default=None),
    token: str | None = Query(default=None),
    response_mode: str = Query(default="json"),
    types: str | None = Query(default=None),
) -> None:
    """Live v1 WebSocket stream of heart rate telemetry (supports read and write)."""
    if types is not None:
        await _deny_websocket(
            websocket,
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="6009",
            error_message="error_types_param_requires_v2_real_time",
        )
        return

    factory = get_session_factory()
    async with factory() as auth_db:
        auth, subprotocol, err_code, err_msg = await _resolve_ws_auth(
            websocket, access_token, widget_id, token, auth_db
        )
    if auth is None:
        await _deny_websocket(
            websocket,
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code=err_code or "7005",
            error_message=err_msg or "token_not_found",
        )
        return
    if not auth.has_scope("data:heart_rate:read") and not auth.has_scope("data:heart_rate:write"):
        await _deny_websocket(
            websocket,
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="6003",
            error_message="error_invalid_scope",
        )
        return

    await websocket.accept(subprotocol=subprotocol)
    is_subscriber = False

    try:
        if auth.has_scope("data:heart_rate:read"):
            registered = await HeartRateService.register_subscriber(
                auth.user_id,
                websocket,
                response_mode,
                is_widget=bool(widget_id),
            )
            if not registered:
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                return
            is_subscriber = True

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
                        if hr_int is not None and not (1 <= hr_int <= 300):
                            await websocket.send_json(
                                {"status": "error", "detail": "heart_rate out of range (1..300)"}
                            )
                            continue
                        bat_int = round(bat_pct) if isinstance(bat_pct, (int, float)) else None
                        raw_rr_ws = (
                            data_obj.get("rr_intervals_ms")
                            if data_obj.get("rr_intervals_ms") is not None
                            else parsed.get("rr_intervals_ms")
                        )
                        raw_hrv_ws = (
                            data_obj.get("hrv_rmssd")
                            if data_obj.get("hrv_rmssd") is not None
                            else parsed.get("hrv_rmssd")
                        )
                        clean_rr_ws, resolved_hrv_ws, hrv_ok = validate_hrv_fields(
                            raw_rr_ws if isinstance(raw_rr_ws, list) else None,
                            raw_hrv_ws if isinstance(raw_hrv_ws, (int, float)) else None,
                        )
                        if not hrv_ok:
                            clean_rr_ws, resolved_hrv_ws = None, None
                        if hr_int is None and bat_int is None:
                            continue
                        async with factory() as write_db:
                            await HeartRateService.record_telemetry(
                                user_id=auth.user_id,
                                heart_rate=hr_int,
                                battery_percent=bat_int,
                                measured_at=measured_ms,
                                db=write_db,
                                rr_intervals_ms=clean_rr_ws,
                                hrv_rmssd=resolved_hrv_ws,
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
    token: str | None = Query(default=None),
    types: str = Query(default="heart_rate"),
) -> None:
    """Live v2 WebSocket stream emitting typed heart_rate, battery_level, and ingestion_pause."""
    factory = get_session_factory()
    async with factory() as auth_db:
        auth, subprotocol, err_code, err_msg = await _resolve_ws_auth(
            websocket, access_token, widget_id, token, auth_db
        )
        active_pause = (
            await HeartRateService.get_active_pause_async(auth.user_id, db=auth_db)
            if auth is not None
            else None
        )
    if auth is None:
        await _deny_websocket(
            websocket,
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code=err_code or "7005",
            error_message=err_msg or "token_not_found",
        )
        return

    requested_types = {t.strip() for t in types.split(",") if t.strip()}
    if not requested_types:
        requested_types = {"heart_rate"}

    type_required_scope = {
        "heart_rate": "data:heart_rate:read",
        "battery_level": "data:battery_level:read",
        "ingestion_pause": "data:ingestion_pause:read",
    }
    valid_types: set[str] = set()
    for t in requested_types:
        req_scope = type_required_scope.get(t)
        if req_scope is not None:
            if not auth.has_scope(req_scope):
                await _deny_websocket(
                    websocket,
                    status_code=status.HTTP_400_BAD_REQUEST,
                    error_code="6003",
                    error_message="error_invalid_scope",
                )
                return
            valid_types.add(t)

    if not valid_types:
        await _deny_websocket(
            websocket,
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="6003",
            error_message="error_invalid_scope",
        )
        return

    await websocket.accept(subprotocol=subprotocol)
    registered = False

    try:
        registered = await HeartRateService.register_v2_subscriber(
            auth.user_id,
            websocket,
            valid_types,
            is_widget=bool(widget_id),
        )
        if not registered:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return

        # If an ingestion pause is currently active, immediately deliver it upon connection
        if "ingestion_pause" in valid_types and active_pause is not None:
            await websocket.send_json(
                {
                    "type": "ingestion_pause",
                    "timestamp": active_pause.started_at,
                    "ingestionPause": active_pause.model_dump(),
                }
            )

        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        if registered:
            await HeartRateService.unregister_v2_subscriber(auth.user_id, websocket)


@router.get("/token/validate", response_model=TokenValidationResponse)
async def validate_token(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_telemetry_auth_context),
) -> TokenValidationResponse:
    """Validate token and return its client_id, scopes, remaining lifetime, and profile_id."""
    response.headers["Cache-Control"] = "no-store"
    auth_header = request.headers.get("authorization")
    raw_token = ""
    if auth_header and auth_header.startswith("Bearer "):
        raw_token = auth_header.removeprefix("Bearer ").strip()
    elif "access_token" in request.query_params:
        raw_token = request.query_params["access_token"]
    elif request.cookies.get(ACCESS_COOKIE_NAME):
        raw_token = (request.cookies.get(ACCESS_COOKIE_NAME) or "").strip()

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
    auth: AuthContext = Depends(require_telemetry_scope("profile:read")),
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


_OAUTH_PAGE_CSS = """
    :root {
      color-scheme: dark light;
      --bg: #0f1419;
      --card: #182026;
      --text: #e6edf3;
      --muted: #8b949e;
      --primary: #58a6ff;
      --primary-ink: #051626;
      --danger: #f85149;
      --success: #7ee787;
      --border: #30363d;
      --panel: rgba(255,255,255,0.04);
    }
    @media (prefers-color-scheme: light) {
      :root {
        --bg: #f4f6f9;
        --card: #ffffff;
        --text: #1f2328;
        --muted: #59636e;
        --primary: #0969da;
        --primary-ink: #ffffff;
        --danger: #cf222e;
        --success: #1a7f37;
        --border: #d0d7de;
        --panel: rgba(15,23,42,0.04);
      }
    }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      background: var(--bg);
      color: var(--text);
      font-family: system-ui, -apple-system, sans-serif;
      padding: 16px;
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 20px;
      max-width: 460px;
      width: 100%;
      padding: 28px;
      box-sizing: border-box;
      box-shadow: 0 12px 32px rgba(0,0,0,0.22);
    }
    h1 { margin: 0 0 8px; font-size: 20px; }
    p { margin: 0 0 16px; color: var(--muted); font-size: 14px; line-height: 1.5; }
    .hint { color: var(--success); font-size: 13px; }
    .warn { color: var(--danger); font-size: 13px; }
    .meta {
      background: var(--panel);
      border-radius: 12px;
      padding: 12px 14px;
      margin-bottom: 18px;
      font-size: 13px;
    }
    .meta div { margin-bottom: 6px; word-break: break-all; }
    .meta div:last-child { margin-bottom: 0; }
    label { display: block; font-size: 13px; font-weight: 600; margin-bottom: 6px; }
    input[type="text"], input[type="password"] {
      width: 100%;
      box-sizing: border-box;
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      margin-bottom: 14px;
      font-size: 14px;
    }
    .code-input {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 18px;
      letter-spacing: 0.14em;
      text-align: center;
      text-transform: uppercase;
    }
    .token-box {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 13px;
    }
    .check-row {
      display: flex;
      align-items: center;
      gap: 8px;
      margin: -4px 0 14px;
      font-size: 13px;
      color: var(--muted);
      cursor: pointer;
    }
    .check-row input { width: auto; margin: 0; }
    details {
      margin: 10px 0 16px;
      padding: 10px 12px;
      border: 1px solid var(--border);
      border-radius: 12px;
      font-size: 13px;
    }
    details summary { cursor: pointer; color: var(--muted); font-weight: 600; }
    details[open] summary { margin-bottom: 10px; }
    .btn-row { display: flex; gap: 10px; }
    button, .btn-link {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 100%;
      box-sizing: border-box;
      padding: 12px;
      border: none;
      border-radius: 999px;
      background: var(--primary);
      color: var(--primary-ink);
      font-weight: 700;
      font-size: 14px;
      text-decoration: none;
      cursor: pointer;
    }
    .btn-secondary {
      background: transparent;
      color: var(--text);
      border: 1px solid var(--border);
    }
    .btn-danger {
      background: transparent;
      color: var(--danger);
      border: 1px solid var(--danger);
    }
    .sso-box {
      margin-top: 16px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      font-size: 12px;
      color: var(--muted);
    }
    .sso-box a { color: var(--primary); text-decoration: none; font-weight: 600; }
    .copy-status { margin-top: 10px; font-size: 13px; color: var(--success); min-height: 18px; }
"""

_OAUTH_UI_SCRIPT = """(function () {
  function wireCopyButtons() {
    var buttons = document.querySelectorAll('[data-copy-target]');
    buttons.forEach(function (btn) {
      btn.addEventListener('click', function () {
        var targetId = btn.getAttribute('data-copy-target');
        var el = targetId ? document.getElementById(targetId) : null;
        if (!el) return;
        var value = 'value' in el ? el.value : (el.textContent || '');
        var statusEl = document.getElementById('copy-status');
        var markCopied = function () {
          var original = btn.getAttribute('data-label') || btn.textContent;
          btn.setAttribute('data-label', original);
          btn.textContent = 'Copied!';
          if (statusEl) statusEl.textContent = 'Access token copied to clipboard.';
          window.setTimeout(function () {
            btn.textContent = original;
          }, 2200);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(value).then(markCopied).catch(function () {
            if (typeof el.select === 'function') {
              el.select();
              document.execCommand('copy');
              markCopied();
            }
          });
        } else if (typeof el.select === 'function') {
          el.select();
          document.execCommand('copy');
          markCopied();
        }
      });
    });
  }

  function wireUserCodeInputs() {
    var inputs = document.querySelectorAll('[data-user-code-input]');
    inputs.forEach(function (input) {
      input.addEventListener('input', function () {
        var cleaned = input.value.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 8);
        if (cleaned.length > 4) {
          input.value = cleaned.slice(0, 4) + '-' + cleaned.slice(4);
        } else {
          input.value = cleaned;
        }
      });
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () {
      wireCopyButtons();
      wireUserCodeInputs();
    });
  } else {
    wireCopyButtons();
    wireUserCodeInputs();
  }
})();
"""


def _is_secure_request(request: Request) -> bool:
    settings = get_settings()
    return (
        settings.environment == "production"
        or request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").lower() == "https"
    )


def _get_public_origin(request: Request) -> str:
    raw_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    proto = raw_proto if raw_proto in ("http", "https") else request.url.scheme
    raw_host = request.headers.get("x-forwarded-host", "").split(",")[0].strip()
    if raw_host and not any(
        ch.isspace() or ch in "/\\@?#" or ord(ch) < 32 or ord(ch) == 127 for ch in raw_host
    ):
        return f"{proto}://{raw_host}"
    return str(request.base_url).rstrip("/")


def _is_truthy_form_flag(val: str | None) -> bool:
    return (val or "").strip().lower() in ("1", "true", "yes", "on")


async def _resolve_consent_session(
    request: Request,
    db: AsyncSession,
) -> AuthContext | None:
    """Resolve active browser session from ACCESS_COOKIE_NAME or scoped OAuth2 consent cookie."""
    access_cookie = (request.cookies.get(ACCESS_COOKIE_NAME) or "").strip()
    if access_cookie:
        try:
            return await authenticate_token_string(access_cookie, db)
        except HTTPException:
            pass

    consent_cookie = (request.cookies.get(_OAUTH2_SESSION_COOKIE) or "").strip()
    if not consent_cookie:
        return None
    try:
        payload = decode_jwt_token(consent_cookie)
    except jwt.PyJWTError:
        return None
    if payload.get("type") != "oauth2_consent_session":
        return None

    user_id = str(payload.get("sub", "")).strip()
    if not user_id:
        return None
    user = await db.get(User, user_id)
    if user is None:
        return None

    raw_iat_ms = payload.get("iat_ms")
    token_iat_ms = (
        int(raw_iat_ms)
        if isinstance(raw_iat_ms, (int, float))
        else int(payload.get("iat", 0)) * 1000
    )
    if user.token_valid_after > 0 and token_iat_ms < user.token_valid_after:
        return None

    raw_scopes = payload.get("scopes")
    scopes = [str(s) for s in raw_scopes] if isinstance(raw_scopes, list) else list(DEFAULT_SCOPES)
    raw_class = str(payload.get("token_class", "api_token"))
    token_class: Literal["interactive", "oauth2_client", "api_token"] = (
        "interactive"
        if raw_class == "interactive"
        else ("oauth2_client" if raw_class == "oauth2_client" else "api_token")
    )
    return AuthContext(
        user_id=user.id,
        scopes=scopes,
        auth_method="jwt",
        token_class=token_class,
    )


def _set_oauth2_session_cookie(
    response: Response,
    request: Request,
    auth: AuthContext,
) -> None:
    """Persist a scoped consent-only HttpOnly cookie under /oauth2 for 1-click future approvals."""
    max_age = 30 * 86400
    if auth.expires_at is not None:
        remaining = int((auth.expires_at - now_ms()) / 1000)
        if remaining <= 0:
            return
        max_age = max(60, min(max_age, remaining))

    session_jwt = create_oauth2_consent_session_token(
        subject=auth.user_id,
        scopes=auth.scopes,
        token_class=auth.token_class,
        expires_delta_seconds=max_age,
    )
    response.set_cookie(
        key=_OAUTH2_SESSION_COOKIE,
        value=session_jwt,
        max_age=max_age,
        httponly=True,
        secure=_is_secure_request(request),
        samesite="lax",
        path="/oauth2",
    )


def _build_pawsitive_signin_url(request: Request) -> str:
    """Build a relative Pawsitive sign-in URL that returns to this exact /oauth2/* page."""
    path = request.url.path or "/oauth2/authorize"
    if not path.startswith("/oauth2/"):
        path = "/oauth2/authorize"
    rel_target = f"{path}?{request.url.query}" if request.url.query else path
    return f"/?{urlencode({'next': rel_target})}"


def _render_sso_provider_note() -> str:
    settings = get_settings()
    providers: list[str] = []
    if settings.voidauth_client_id:
        providers.append("VoidAuth")
    if settings.discord_client_id:
        providers.append("Discord")
    if settings.google_client_id:
        providers.append("Google")
    if not providers:
        return "Sign in to your Pawsitive account, and you will be returned here automatically."
    provider_text = " / ".join(providers)
    return (
        f"Sign in to your Pawsitive account ({html.escape(provider_text)}), "
        "and you will be returned here automatically to approve access."
    )


async def _resolve_session_username(auth: AuthContext | None, db: AsyncSession) -> str | None:
    if auth is None:
        return None
    user = await db.get(User, auth.user_id)
    if user and user.username:
        return user.username
    return "pawsitive-user"


def _render_signed_in_auth_html(username: str) -> str:
    safe_user = html.escape(username)
    return (
        f'<p class="hint">Signed in to Pawsitive as <strong>@{safe_user}</strong>. '
        "Click below to complete authorization.</p>"
        "<details>"
        "<summary>Use a different Personal Access Token</summary>"
        '<input name="token" type="password" autocomplete="off" '
        'placeholder="Optional: paw_pat_... or session token" />'
        '<label class="check-row">'
        '<input type="checkbox" name="remember_session" value="1" checked />'
        "<span>Keep me signed in on this browser for future approvals</span>"
        "</label>"
        "</details>"
    )


def _render_signed_out_prompt_html(signin_url: str) -> str:
    safe_signin = html.escape(signin_url)
    return (
        f"<p>{_render_sso_provider_note()}</p>"
        '<div class="btn-row" style="margin-bottom: 14px;">'
        f'<a class="btn-link" href="{safe_signin}">Sign in with Pawsitive</a>'
        "</div>"
    )


async def _authenticate_oauth_form_caller(
    request: Request,
    token: str | None,
    db: AsyncSession,
) -> tuple[AuthContext, bool]:
    """Authenticate an OAuth2 form submission. Returns (AuthContext, used_pasted_token)."""
    auth_header = request.headers.get("authorization")
    if auth_header and auth_header.startswith("Bearer "):
        raw_header_token = auth_header.removeprefix("Bearer ").strip()
        if raw_header_token:
            return await authenticate_token_string(raw_header_token, db), False

    if token and token.strip():
        return await authenticate_token_string(token.strip(), db), True

    session_auth = await _resolve_consent_session(request, db)
    if session_auth is not None:
        return session_auth, False

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required to approve OAuth2 consent",
    )


def _render_web_page_token_html(
    *,
    client_id: str,
    granted_scopes: list[str],
    issued_value: str,
    value_label: str,
) -> str:
    safe_client = html.escape(client_id)
    safe_scopes = ", ".join(html.escape(s) for s in granted_scopes)
    safe_value = html.escape(issued_value)
    safe_label = html.escape(value_label)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorization Complete — Pawsitive</title>
  <style>{_OAUTH_PAGE_CSS}</style>
  <script src="/oauth2/assets/oauth-ui.js" defer></script>
</head>
<body>
  <div class="card">
    <h1>Authorization Complete</h1>
    <p>Copy your {safe_label.lower()} below and paste it into your desktop application.</p>
    <div class="meta">
      <div><strong>Client ID:</strong> {safe_client}</div>
      <div><strong>Granted Scopes:</strong> {safe_scopes}</div>
    </div>
    <label for="issued-token">{safe_label}</label>
    <input id="issued-token" class="token-box" type="text" readonly value="{safe_value}" />
    <button type="button" data-copy-target="issued-token">Copy {safe_label}</button>
    <div id="copy-status" class="copy-status" aria-live="polite"></div>
    <div class="sso-box">
      You can close this tab after pasting the token, or
      <a href="/ui/integrations">open Integration Status</a>.
    </div>
  </div>
</body>
</html>"""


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


async def _issue_oauth2_authorization_response(
    *,
    auth: AuthContext,
    response_type: str,
    response_mode: str,
    client_id: str,
    redirect_uri: str,
    requested_scopes: list[str],
    state: str,
    code_challenge: str | None,
    code_challenge_method: str | None,
    db: AsyncSession,
) -> Response:
    granted_scopes = [s for s in requested_scopes if auth.has_scope(s) and s != "*"]
    if not granted_scopes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No permitted scopes were granted from the requested set.",
        )

    if response_type == "token":
        raw_pat, ttl_seconds = await AuthService.issue_oauth2_implicit_token(
            db=db,
            user_id=auth.user_id,
            client_id=client_id,
            granted_scopes=granted_scopes,
        )
        if response_mode == "web_page":
            return HTMLResponse(
                content=_render_web_page_token_html(
                    client_id=client_id,
                    granted_scopes=granted_scopes,
                    issued_value=raw_pat,
                    value_label="Access Token",
                ),
                status_code=status.HTTP_200_OK,
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )
        fragment_params: dict[str, str] = {
            "access_token": raw_pat,
            "token_type": "bearer",
            "expires_in": str(ttl_seconds),
            "scope": ",".join(granted_scopes),
        }
        if state:
            fragment_params["state"] = state
        return RedirectResponse(
            url=f"{redirect_uri}#{urlencode(fragment_params)}",
            status_code=status.HTTP_302_FOUND,
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    encoded_code = await AuthService.issue_oauth2_auth_code(
        db=db,
        user_id=auth.user_id,
        client_id=client_id,
        redirect_uri=redirect_uri,
        granted_scopes=granted_scopes,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )
    if response_mode == "web_page":
        return HTMLResponse(
            content=_render_web_page_token_html(
                client_id=client_id,
                granted_scopes=granted_scopes,
                issued_value=encoded_code,
                value_label="Authorization Code",
            ),
            status_code=status.HTTP_200_OK,
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )
    query_params: dict[str, str] = {"code": encoded_code}
    if state:
        query_params["state"] = state
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(
        url=f"{redirect_uri}{sep}{urlencode(query_params)}",
        status_code=status.HTTP_302_FOUND,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


def _validate_pkce_params(
    code_challenge: str | None, code_challenge_method: str | None
) -> tuple[str | None, str | None]:
    if not code_challenge:
        return None, None
    method = code_challenge_method or "S256"
    if method not in ("S256", "plain"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported code_challenge_method. Expected 'S256' or 'plain'.",
        )
    return code_challenge, method


def _verify_pkce_verifier(
    code_verifier: str | None,
    code_challenge: str,
    code_challenge_method: str,
) -> bool:
    if not code_verifier or not (43 <= len(code_verifier) <= 128):
        return False
    if code_challenge_method == "S256":
        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
        computed = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
        return hmac.compare_digest(computed, code_challenge)
    if code_challenge_method == "plain":
        return hmac.compare_digest(code_verifier, code_challenge)
    return False


def _normalize_response_mode(response_mode: str) -> str:
    cleaned = response_mode.strip().lower() or "fragment"
    if cleaned not in ("fragment", "web_page", "query"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported response_mode. Expected 'fragment', 'query', or 'web_page'.",
        )
    return cleaned


async def oauth2_ui_script_endpoint() -> Response:
    """Serve CSP-compliant external JS helper for OAuth2 consent and device pages."""
    return Response(
        content=_OAUTH_UI_SCRIPT,
        media_type="application/javascript; charset=utf-8",
        headers={"Cache-Control": "public, max-age=3600"},
    )


@router.get("/oauth2/authorize", response_model=None)
async def oauth2_authorize_endpoint(
    request: Request,
    response_type: str = Query(default="token"),
    response_mode: str = Query(default="fragment"),
    client_id: str = Query(default="telemetry-client"),
    redirect_uri: str = Query(default="http://localhost:7385/"),
    scope: str = Query(default="data:heart_rate:read data:statistics:read"),
    state: str = Query(default=""),
    code_challenge: str | None = Query(default=None),
    code_challenge_method: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """OAuth2 authorization endpoint supporting token, code, and web_page with POST+CSRF consent."""
    if response_type not in ("token", "code"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported response_type. Expected 'token' or 'code'.",
        )

    normalized_mode = _normalize_response_mode(response_mode)
    if normalized_mode != "web_page":
        AuthService.validate_redirect_uri(redirect_uri)
    elif len(redirect_uri) > 2048 or any(ord(ch) < 32 or ord(ch) == 127 for ch in redirect_uri):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid redirect_uri parameter",
        )
    pkce_challenge, pkce_method = _validate_pkce_params(code_challenge, code_challenge_method)
    requested_scopes = _parse_oauth_scopes(scope)

    # Programmatic API callers supplying explicit Authorization: Bearer header resolve immediately
    auth_header = request.headers.get("authorization")
    if auth_header and auth_header.startswith("Bearer "):
        raw_token = auth_header.removeprefix("Bearer ").strip()
        if raw_token:
            auth = await authenticate_token_string(raw_token, db)
            return await _issue_oauth2_authorization_response(
                auth=auth,
                response_type=response_type,
                response_mode=normalized_mode,
                client_id=client_id,
                redirect_uri=redirect_uri,
                requested_scopes=requested_scopes,
                state=state,
                code_challenge=pkce_challenge,
                code_challenge_method=pkce_method,
                db=db,
            )

    # Interactive browser consent screen: submits strictly via POST + signed CSRF cookie/token
    csrf_nonce = secrets.token_urlsafe(24)
    csrf_token = create_consent_csrf_token(
        nonce=csrf_nonce,
        client_id=client_id,
        redirect_uri=redirect_uri,
        scope=scope,
        response_type=response_type,
        response_mode=normalized_mode,
    )
    session_auth = await _resolve_consent_session(request, db)
    signed_in_user = await _resolve_session_username(session_auth, db)

    safe_client = html.escape(client_id)
    safe_redirect = html.escape(redirect_uri or "(in-browser copy page)")
    safe_redirect_raw = html.escape(redirect_uri)
    safe_scopes = ", ".join(html.escape(s) for s in requested_scopes)
    safe_response_type = html.escape(response_type)
    safe_response_mode = html.escape(normalized_mode)
    safe_scope_raw = html.escape(scope)
    safe_state = html.escape(state)
    safe_csrf = html.escape(csrf_token)
    safe_pkce_c = html.escape(pkce_challenge or "")
    safe_pkce_m = html.escape(pkce_method or "")
    delivery_line = (
        "<div><strong>Delivery:</strong> Display copyable token in browser</div>"
        if normalized_mode == "web_page"
        else f"<div><strong>Redirect URI:</strong> {safe_redirect}</div>"
    )
    hidden_fields = (
        f'<input type="hidden" name="csrf_token" value="{safe_csrf}" />'
        f'<input type="hidden" name="response_type" value="{safe_response_type}" />'
        f'<input type="hidden" name="response_mode" value="{safe_response_mode}" />'
        f'<input type="hidden" name="client_id" value="{safe_client}" />'
        f'<input type="hidden" name="redirect_uri" value="{safe_redirect_raw}" />'
        f'<input type="hidden" name="scope" value="{safe_scope_raw}" />'
        f'<input type="hidden" name="state" value="{safe_state}" />'
        f'<input type="hidden" name="code_challenge" value="{safe_pkce_c}" />'
        f'<input type="hidden" name="code_challenge_method" value="{safe_pkce_m}" />'
    )
    if signed_in_user is not None:
        action_section_html = (
            '<form method="post" action="/oauth2/authorize">'
            f"{hidden_fields}"
            f"{_render_signed_in_auth_html(signed_in_user)}"
            '<button type="submit">Authorize Integration</button>'
            "</form>"
        )
    else:
        signin_url = _build_pawsitive_signin_url(request)
        action_section_html = (
            f"{_render_signed_out_prompt_html(signin_url)}"
            "<details>"
            "<summary>Advanced: Authorize with an existing Personal Access Token</summary>"
            '<form method="post" action="/oauth2/authorize">'
            f"{hidden_fields}"
            '<label for="oauth-token-input">Personal Access Token or Session Token</label>'
            '<input id="oauth-token-input" name="token" type="password" autocomplete="off" '
            'placeholder="paw_pat_... token" required />'
            '<label class="check-row">'
            '<input type="checkbox" name="remember_session" value="1" checked />'
            "<span>Keep me signed in on this browser for future approvals</span>"
            "</label>"
            '<button type="submit">Authorize with Token</button>'
            "</form>"
            "</details>"
        )
    consent_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize Application — Pawsitive</title>
  <style>{_OAUTH_PAGE_CSS}</style>
</head>
<body>
  <div class="card">
    <h1>Authorize Telemetry Access</h1>
    <p>An external integration is requesting access to your live biometric stream.</p>
    <div class="meta">
      <div><strong>Client ID:</strong> {safe_client}</div>
      {delivery_line}
      <div><strong>Scopes:</strong> {safe_scopes}</div>
    </div>
    {action_section_html}
  </div>
</body>
</html>"""
    html_res = HTMLResponse(
        content=consent_html,
        status_code=status.HTTP_200_OK,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )
    html_res.set_cookie(
        key=_CONSENT_CSRF_COOKIE,
        value=csrf_nonce,
        max_age=600,
        httponly=True,
        secure=_is_secure_request(request),
        samesite="lax",
        path="/oauth2/authorize",
    )
    return html_res


async def _read_form_or_json_body(request: Request) -> dict[str, Any]:
    """Parse either application/json or form-encoded request bodies cleanly."""
    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        try:
            raw_json = await request.json()
            return raw_json if isinstance(raw_json, dict) else {}
        except ValueError:
            return {}
    if "application/x-www-form-urlencoded" in content_type or "multipart/form-data" in content_type:
        form_data = await request.form()
        return {k: str(v) for k, v in form_data.items()}
    try:
        raw_json = await request.json()
        return raw_json if isinstance(raw_json, dict) else {}
    except ValueError:
        return {}


@router.post("/oauth2/authorize", response_model=None)
async def oauth2_authorize_post_endpoint(
    request: Request,
    csrf_token: str = Form(...),
    response_type: str = Form(default="token"),
    response_mode: str = Form(default="fragment"),
    client_id: str = Form(default="telemetry-client"),
    redirect_uri: str = Form(default=""),
    scope: str = Form(default="data:heart_rate:read data:statistics:read"),
    state: str = Form(default=""),
    code_challenge: str | None = Form(default=None),
    code_challenge_method: str | None = Form(default=None),
    token: str | None = Form(default=None),
    remember_session: str | None = Form(default=None),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Process POST OAuth2 consent form with CSRF token + double-submit cookie verification."""
    if response_type not in ("token", "code"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported response_type. Expected 'token' or 'code'.",
        )

    normalized_mode = _normalize_response_mode(response_mode)
    if normalized_mode != "web_page":
        AuthService.validate_redirect_uri(redirect_uri)
    elif len(redirect_uri) > 2048 or any(ord(ch) < 32 or ord(ch) == 127 for ch in redirect_uri):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid redirect_uri parameter",
        )
    pkce_challenge, pkce_method = _validate_pkce_params(
        code_challenge or None, code_challenge_method or None
    )

    cookie_nonce = request.cookies.get(_CONSENT_CSRF_COOKIE)
    if not cookie_nonce:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing OAuth2 consent CSRF cookie",
        )
    try:
        csrf_payload = decode_jwt_token(csrf_token)
    except jwt.PyJWTError as err:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired OAuth2 consent CSRF token",
        ) from err

    if (
        csrf_payload.get("type") != "oauth2_consent_csrf"
        or not hmac.compare_digest(str(csrf_payload.get("nonce", "")), cookie_nonce)
        or csrf_payload.get("client_id") != client_id
        or csrf_payload.get("redirect_uri") != redirect_uri
        or csrf_payload.get("scope") != scope
        or csrf_payload.get("response_type") != response_type
        or csrf_payload.get("response_mode", "fragment") != normalized_mode
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="OAuth2 consent CSRF verification failed",
        )

    auth, used_pasted_token = await _authenticate_oauth_form_caller(request, token, db)
    requested_scopes = _parse_oauth_scopes(scope)
    auth_res = await _issue_oauth2_authorization_response(
        auth=auth,
        response_type=response_type,
        response_mode=normalized_mode,
        client_id=client_id,
        redirect_uri=redirect_uri,
        requested_scopes=requested_scopes,
        state=state,
        code_challenge=pkce_challenge,
        code_challenge_method=pkce_method,
        db=db,
    )
    if used_pasted_token and _is_truthy_form_flag(remember_session):
        _set_oauth2_session_cookie(auth_res, request, auth)
    auth_res.delete_cookie(key=_CONSENT_CSRF_COOKIE, path="/oauth2/authorize")
    return auth_res


@router.post(
    "/oauth2/device_authorization",
    dependencies=[Depends(rate_limit_ip("oauth2_device_auth", limit=30, window_seconds=60))],
)
async def oauth2_device_authorization_endpoint(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """RFC 8628 Device Authorization Endpoint (accepts Form or JSON)."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    body_dict = await _read_form_or_json_body(request)
    resolved_client = str(body_dict.get("client_id") or "telemetry-device").strip()
    if not resolved_client:
        resolved_client = "telemetry-device"
    resolved_scope_raw = str(body_dict.get("scope") or "")
    parsed_scopes = _parse_oauth_scopes(resolved_scope_raw)
    origin = _get_public_origin(request)
    return await AuthService.create_device_authorization(
        db=db,
        client_id=resolved_client,
        scopes=parsed_scopes,
        base_origin=origin,
    )


async def oauth2_device_verify_get_endpoint(
    request: Request,
    user_code: str = Query(default=""),
    db: AsyncSession = Depends(get_db),
) -> HTMLResponse:
    """RFC 8628 Device Verification UI (GET /oauth2/device)."""
    csrf_nonce = secrets.token_urlsafe(24)
    csrf_token = create_device_csrf_token(csrf_nonce)
    session_auth = await _resolve_consent_session(request, db)
    signed_in_user = await _resolve_session_username(session_auth, db)

    normalized_code = AuthService.normalize_device_user_code(user_code) if user_code.strip() else ""
    preview_html = ""
    if normalized_code:
        found = await AuthService.get_device_code_by_user_code(db, normalized_code)
        if found is None:
            preview_html = (
                '<p class="warn">Code not found. Double-check the code shown on your device.</p>'
            )
        elif found.expires_at < now_ms():
            preview_html = (
                '<p class="warn">This device code has expired. Request a new code on your app.</p>'
            )
        elif found.status != "pending":
            preview_html = (
                f'<p class="warn">This device code has already been '
                f"{html.escape(found.status)}.</p>"
            )
        else:
            safe_client = html.escape(found.client_id)
            safe_scopes = ", ".join(html.escape(s) for s in found.scopes)
            preview_html = (
                '<div class="meta">'
                f"<div><strong>Client ID:</strong> {safe_client}</div>"
                f"<div><strong>Requested Scopes:</strong> {safe_scopes}</div>"
                "</div>"
            )

    safe_user_code = html.escape(normalized_code)
    safe_csrf = html.escape(csrf_token)
    if signed_in_user is not None:
        device_action_html = (
            '<form method="post" action="/oauth2/device">'
            f'<input type="hidden" name="csrf_token" value="{safe_csrf}" />'
            '<label for="device-user-code">Device Code</label>'
            '<input id="device-user-code" class="code-input" name="user_code" type="text" '
            f'value="{safe_user_code}" placeholder="XXXX-XXXX" autocomplete="off" '
            'data-user-code-input="1" required />'
            f"{_render_signed_in_auth_html(signed_in_user)}"
            '<div class="btn-row">'
            '<button type="submit" name="action" value="approve">Approve Device</button>'
            '<button type="submit" name="action" value="deny" class="btn-danger">Deny</button>'
            "</div>"
            "</form>"
        )
    else:
        signin_url = _build_pawsitive_signin_url(request)
        device_action_html = (
            f"{_render_signed_out_prompt_html(signin_url)}"
            "<details>"
            "<summary>Advanced: Authorize with an existing Personal Access Token</summary>"
            '<form method="post" action="/oauth2/device">'
            f'<input type="hidden" name="csrf_token" value="{safe_csrf}" />'
            '<label for="device-user-code">Device Code</label>'
            '<input id="device-user-code" class="code-input" name="user_code" type="text" '
            f'value="{safe_user_code}" placeholder="XXXX-XXXX" autocomplete="off" '
            'data-user-code-input="1" required />'
            '<label for="device-token-input">Personal Access Token or Session Token</label>'
            '<input id="device-token-input" name="token" type="password" autocomplete="off" '
            'placeholder="paw_pat_... token" required />'
            '<label class="check-row">'
            '<input type="checkbox" name="remember_session" value="1" checked />'
            "<span>Keep me signed in on this browser for future approvals</span>"
            "</label>"
            '<div class="btn-row">'
            '<button type="submit" name="action" value="approve">Approve Device</button>'
            '<button type="submit" name="action" value="deny" class="btn-danger">Deny</button>'
            "</div>"
            "</form>"
            "</details>"
        )
    device_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Verify Device — Pawsitive</title>
  <style>{_OAUTH_PAGE_CSS}</style>
  <script src="/oauth2/assets/oauth-ui.js" defer></script>
</head>
<body>
  <div class="card">
    <h1>Authorize Device</h1>
    <p>Enter the verification code shown in your external application to grant telemetry access.</p>
    {preview_html}
    {device_action_html}
  </div>
</body>
</html>"""
    html_res = HTMLResponse(
        content=device_html,
        status_code=status.HTTP_200_OK,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )
    html_res.set_cookie(
        key=_DEVICE_CSRF_COOKIE,
        value=csrf_nonce,
        max_age=600,
        httponly=True,
        secure=_is_secure_request(request),
        samesite="lax",
        path="/oauth2/device",
    )
    return html_res


async def oauth2_device_verify_post_endpoint(
    request: Request,
    csrf_token: str = Form(...),
    user_code: str = Form(...),
    action: str = Form(default="approve"),
    token: str | None = Form(default=None),
    remember_session: str | None = Form(default=None),
    db: AsyncSession = Depends(get_db),
) -> HTMLResponse:
    """Process POST /oauth2/device Approve/Deny action with double-submit CSRF verification."""
    cookie_nonce = request.cookies.get(_DEVICE_CSRF_COOKIE)
    if not cookie_nonce:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing OAuth2 device CSRF cookie",
        )
    try:
        csrf_payload = decode_jwt_token(csrf_token)
    except jwt.PyJWTError as err:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired OAuth2 device CSRF token",
        ) from err

    if csrf_payload.get("type") != "oauth2_device_csrf" or not hmac.compare_digest(
        str(csrf_payload.get("nonce", "")), cookie_nonce
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="OAuth2 device CSRF verification failed",
        )

    cleaned_action = action.strip().lower()
    if cleaned_action not in ("approve", "deny"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid action. Expected 'approve' or 'deny'.",
        )
    typed_action: Literal["approve", "deny"] = "approve" if cleaned_action == "approve" else "deny"

    auth, used_pasted_token = await _authenticate_oauth_form_caller(request, token, db)
    row = await AuthService.decide_device_authorization(
        db=db,
        user_code=user_code,
        user_id=auth.user_id,
        caller_has_scope=auth.has_scope,
        action=typed_action,
    )

    safe_client = html.escape(row.client_id)
    if typed_action == "approve":
        title = "Device Approved — Pawsitive"
        heading = "Device Approved"
        message = (
            f"Access has been granted to <strong>{safe_client}</strong>. "
            "You can return to your application now."
        )
    else:
        title = "Authorization Denied — Pawsitive"
        heading = "Authorization Denied"
        message = f"Access request from <strong>{safe_client}</strong> was denied."

    done_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{title}</title>
  <style>{_OAUTH_PAGE_CSS}</style>
</head>
<body>
  <div class="card">
    <h1>{heading}</h1>
    <p>{message}</p>
    <div class="btn-row">
      <a class="btn-link" href="/ui/integrations">View Integration Status</a>
      <a class="btn-link btn-secondary" href="/">Open Pawsitive</a>
    </div>
  </div>
</body>
</html>"""
    html_res = HTMLResponse(
        content=done_html,
        status_code=status.HTTP_200_OK,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )
    if used_pasted_token and _is_truthy_form_flag(remember_session):
        _set_oauth2_session_cookie(html_res, request, auth)
    html_res.delete_cookie(key=_DEVICE_CSRF_COOKIE, path="/oauth2/device")
    return html_res


async def ui_integrations_page() -> HTMLResponse:
    """Branded confirmation page for authorized external telemetry integrations."""
    page_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Integration Connected — Pawsitive</title>
  <style>{_OAUTH_PAGE_CSS}</style>
</head>
<body>
  <div class="card">
    <h1>Integration Connected</h1>
    <p>
      Your external telemetry integration is authorized with Pawsitive. You can monitor live
      biometrics or manage and revoke API tokens anytime from the dashboard.
    </p>
    <div class="btn-row">
      <a class="btn-link" href="/?tab=heart_rate&amp;hrTab=integrations">
        Manage Tokens &amp; Integrations
      </a>
      <a class="btn-link btn-secondary" href="/?tab=heart_rate">Open Live Heart Rate</a>
    </div>
  </div>
</body>
</html>"""
    return HTMLResponse(
        content=page_html,
        status_code=status.HTTP_200_OK,
        headers={"Cache-Control": "no-store"},
    )


async def ui_fallback_redirect(rest: str) -> RedirectResponse:
    """Redirect legacy /ui/* browser paths cleanly to the Pawsitive Web UI."""
    _ = rest
    return RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)


async def widget_short_redirect(widget_id: str, request: Request) -> RedirectResponse:
    """Redirect /widget/{widget_id} to Pawsitive's native OBS overlay /widget/view/{widget_id}."""
    if widget_id == "view":
        return RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)
    target = f"/widget/view/{widget_id}"
    if request.url.query:
        target = f"{target}?{request.url.query}"
    return RedirectResponse(url=target, status_code=status.HTTP_302_FOUND)


@router.post(
    "/oauth2/token",
    response_model=None,
    dependencies=[Depends(rate_limit_ip("oauth2_token", limit=60, window_seconds=60))],
)
async def oauth2_token_endpoint(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> Response | dict[str, Any]:
    """OAuth2 Token Endpoint supporting authorization_code (PKCE), device_code, & refresh_token."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    body_dict = await _read_form_or_json_body(request)
    resolved_grant = str(body_dict.get("grant_type") or "")
    resolved_code = body_dict.get("code")
    resolved_device_code = body_dict.get("device_code")
    resolved_refresh = body_dict.get("refresh_token")
    resolved_client = body_dict.get("client_id")
    resolved_redirect = body_dict.get("redirect_uri")
    resolved_verifier = body_dict.get("code_verifier")

    if resolved_grant == _DEVICE_CODE_GRANT_TYPE:
        if not resolved_device_code:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={
                    "error": "invalid_request",
                    "error_description": "missing device_code",
                },
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )
        status_code, body = await AuthService.poll_device_token(
            db=db,
            device_code=str(resolved_device_code),
            client_id=str(resolved_client) if resolved_client else None,
        )
        return JSONResponse(
            status_code=status_code,
            content=body,
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    if resolved_grant == "authorization_code":
        if not resolved_code:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing authorization code",
            )
        try:
            decoded = decode_jwt_token(str(resolved_code))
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

        expected_client = str(decoded.get("client_id", ""))
        if not resolved_client or str(resolved_client) != expected_client:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="client_id does not match authorization code",
            )

        expected_redirect = str(decoded.get("redirect_uri", ""))
        if expected_redirect and str(resolved_redirect or "") != expected_redirect:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="redirect_uri does not match authorization code",
            )

        expected_challenge = decoded.get("code_challenge")
        if expected_challenge:
            challenge_method = str(decoded.get("code_challenge_method", "S256"))
            if not _verify_pkce_verifier(
                str(resolved_verifier) if resolved_verifier else None,
                str(expected_challenge),
                challenge_method,
            ):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid or missing PKCE code_verifier",
                )

        raw_scopes = decoded.get("scopes")
        scopes = (
            [str(s) for s in raw_scopes]
            if isinstance(raw_scopes, list)
            else _parse_oauth_scopes("")
        )
        return await AuthService.exchange_oauth2_auth_code(
            db=db,
            jti=str(decoded.get("jti", "")),
            user_id=str(decoded.get("sub", "")),
            expected_client=expected_client,
            scopes=scopes,
        )

    if resolved_grant == "refresh_token":
        if not resolved_refresh:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing refresh_token",
            )
        rotated = await AuthService.refresh_user_tokens(db=db, refresh_token=str(resolved_refresh))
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

    await AuthService.revoke_oauth2_token(
        db=db,
        raw_token=str(raw_token),
        caller_user_id=auth_ctx.user_id if auth_ctx else None,
    )
    return {"status": "ok"}
