import logging
import re
import time
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from src.api.deps import TelemetryHTTPException
from src.api.v1 import api_v1_router
from src.core.config import get_settings
from src.core.database import dispose_engine, get_engine, init_db
from src.core.logging import configure_logging, request_id_var
from src.services.heart_rate_service import HeartRateService
from src.services.janitor_service import JanitorService
from src.services.rate_limit_service import rate_limit_ip

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
logger = logging.getLogger("pawsitive.http")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    configure_logging()
    await init_db()
    if get_settings().environment != "testing":
        JanitorService.start_background_loop()
    yield
    await JanitorService.stop_background_loop()
    await HeartRateService.shutdown_all_bridges()
    await dispose_engine()


def create_app() -> FastAPI:
    settings = get_settings()

    # Public OpenAPI documentation is available in development/testing; disabled in production
    openapi_url = "/openapi.json" if settings.environment != "production" else None
    docs_url = "/docs" if settings.environment != "production" else None
    redoc_url = "/redoc" if settings.environment != "production" else None

    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Local-First LWW synchronization, full cloud backup, pluggable S3/Local media "
            "storage, and OAuth2 + Scoped API Token backend for Pawsitive."
        ),
        lifespan=lifespan,
        openapi_url=openapi_url,
        docs_url=docs_url,
        redoc_url=redoc_url,
    )

    # In production, wildcard CORS origins must not reflect credentials
    allow_credentials = True
    if "*" in settings.cors_origins or settings.cors_origins == ["*"]:
        allow_credentials = False

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=allow_credentials,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Accept",
            "If-None-Match",
            "X-Device-Secret",
            "X-CSRF-Token",
        ],
    )
    application.add_middleware(GZipMiddleware, minimum_size=1024)

    @application.exception_handler(TelemetryHTTPException)
    async def telemetry_http_exception_handler(
        _request: Request,
        exc: TelemetryHTTPException,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "detail": exc.detail,
                "error_code": exc.error_code,
                "error_message": exc.error_message,
            },
            headers=exc.headers,
        )

    @application.middleware("http")
    async def request_id_and_security_headers_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        incoming_id = request.headers.get("x-request-id", "").strip()
        req_id = incoming_id if _REQUEST_ID_RE.match(incoming_id) else uuid.uuid4().hex
        token = request_id_var.set(req_id)
        started = time.perf_counter()
        try:
            response = await call_next(request)
        finally:
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
            request_id_var.reset(token)

        response.headers["X-Request-ID"] = req_id
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        path = request.url.path
        if path.startswith(("/api/", "/oauth2/")):
            response.headers.setdefault("Cache-Control", "no-store")
        logger.info(
            "http_request",
            extra={
                "structured": {
                    "request_id": req_id,
                    "method": request.method,
                    "path": path,
                    "status_code": response.status_code,
                    "duration_ms": elapsed_ms,
                }
            },
        )
        return response

    @application.get("/health", tags=["Health"], response_model=None)
    async def health_check() -> JSONResponse:
        from sqlalchemy import text

        db_status = "connected"
        try:
            engine = get_engine()
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
        except Exception:
            db_status = "unavailable"

        is_healthy = db_status == "connected"
        body = {
            "service": settings.app_name,
            "status": "healthy" if is_healthy else "degraded",
            "database": db_status,
            "version": settings.app_version,
            "protocol_version": settings.protocol_version,
            "min_client_version": settings.min_client_version,
            "storage_backend": settings.storage_backend,
            "features": [
                "oauth2_discord_google",
                "oauth2_authorization_server",
                "oauth2_device_flow",
                "scoped_api_tokens",
                "entry_sync",
                "unified_state_sync",
                "cloud_backup_v2_and_legacy",
                "media_storage_deduplicated",
                "lww_conflict_resolution",
                "heart_rate_scope_ready",
                "telemetry_batch_ingest",
                "telemetry_intraday_buckets",
                "telemetry_websocket_v2",
                "broadcast_widgets",
                "broadcast_widgets_v2",
                "hrv_biometrics",
                "encrypted_audio_memos",
            ],
        }
        return JSONResponse(content=body, status_code=200 if is_healthy else 503)

    application.include_router(api_v1_router)

    from src.api.v1.heart_rate import (
        oauth2_authorize_endpoint,
        oauth2_authorize_post_endpoint,
        oauth2_device_authorization_endpoint,
        oauth2_device_verify_get_endpoint,
        oauth2_device_verify_post_endpoint,
        oauth2_token_endpoint,
        oauth2_ui_script_endpoint,
        revoke_oauth_token,
        stream_real_time_v2,
        ui_fallback_redirect,
        ui_integrations_page,
        widget_short_redirect,
    )

    application.get("/oauth2/assets/oauth-ui.js", include_in_schema=False)(
        oauth2_ui_script_endpoint
    )
    application.get("/oauth2/authorize", response_model=None, tags=["Auth"])(
        oauth2_authorize_endpoint
    )
    application.post("/oauth2/authorize", response_model=None, tags=["Auth"])(
        oauth2_authorize_post_endpoint
    )
    application.post(
        "/oauth2/device_authorization",
        status_code=200,
        tags=["Auth"],
        dependencies=[Depends(rate_limit_ip("oauth2_device_auth", limit=30, window_seconds=60))],
    )(oauth2_device_authorization_endpoint)
    application.get("/oauth2/device", response_model=None, tags=["Auth"])(
        oauth2_device_verify_get_endpoint
    )
    application.post("/oauth2/device", response_model=None, tags=["Auth"])(
        oauth2_device_verify_post_endpoint
    )
    application.post(
        "/oauth2/token",
        status_code=200,
        response_model=None,
        tags=["Auth"],
        dependencies=[Depends(rate_limit_ip("oauth2_token", limit=60, window_seconds=60))],
    )(oauth2_token_endpoint)
    application.post("/oauth2/revoke", status_code=200, tags=["Auth"])(revoke_oauth_token)
    application.websocket("/api/v2/data/real_time")(stream_real_time_v2)

    application.get("/ui/integrations", include_in_schema=False)(ui_integrations_page)
    application.get("/ui/{rest:path}", include_in_schema=False)(ui_fallback_redirect)
    application.get("/widget/{widget_id}", include_in_schema=False)(widget_short_redirect)

    static_path = Path(settings.static_dir)
    if not static_path.exists():
        local_static = Path("./static")
        if local_static.exists():
            static_path = local_static

    if static_path.exists() and (static_path / "index.html").is_file():
        resolved_static = static_path.resolve()
        assets_dir = resolved_static / "assets"
        if assets_dir.exists():
            application.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @application.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str) -> FileResponse:
            clean_path = full_path.strip().lstrip("/")
            if (
                clean_path.startswith("api/")
                or clean_path.startswith("oauth2/")
                or clean_path.startswith("ui/")
                or clean_path in ("api", "oauth2", "ui", "health", "docs", "redoc", "openapi.json")
            ):
                raise HTTPException(status_code=404, detail="Not Found")

            try:
                target = (resolved_static / clean_path).resolve()
                target.relative_to(resolved_static)
            except (ValueError, RuntimeError):
                raise HTTPException(status_code=404, detail="Not Found") from None

            if clean_path and target.is_file():
                return FileResponse(target)
            return FileResponse(
                resolved_static / "index.html",
                headers={"Cache-Control": "no-cache"},
            )
    else:
        application.get("/", tags=["Health"])(health_check)

    return application


app = create_app()
