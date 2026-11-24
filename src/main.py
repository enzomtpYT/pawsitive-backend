from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from src.api.v1 import api_v1_router
from src.core.config import get_settings
from src.core.database import dispose_engine, get_engine, init_db
from src.services.heart_rate_service import HeartRateService


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    await init_db()
    yield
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
        allow_methods=["*"],
        allow_headers=["*"],
    )
    application.add_middleware(GZipMiddleware, minimum_size=1024)

    @application.get("/health", tags=["Health"])
    async def health_check() -> dict[str, Any]:
        from sqlalchemy import text

        db_status = "connected"
        try:
            engine = get_engine()
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
        except Exception:
            db_status = "unavailable"

        return {
            "service": settings.app_name,
            "status": "healthy" if db_status == "connected" else "degraded",
            "database": db_status,
            "version": settings.app_version,
            "protocol_version": settings.protocol_version,
            "min_client_version": settings.min_client_version,
            "storage_backend": settings.storage_backend,
            "features": [
                "oauth2_discord_google",
                "oauth2_authorization_server",
                "scoped_api_tokens",
                "entry_sync",
                "unified_state_sync",
                "cloud_backup_v2_and_legacy",
                "media_storage_deduplicated",
                "lww_conflict_resolution",
                "heart_rate_scope_ready",
                "telemetry_websocket_v2",
                "broadcast_widgets",
            ],
        }

    application.include_router(api_v1_router)

    from src.api.v1.heart_rate import (
        oauth2_authorize_endpoint,
        oauth2_token_endpoint,
        revoke_oauth_token,
        stream_real_time_v2,
    )

    application.get("/oauth2/authorize", response_model=None, tags=["Auth"])(
        oauth2_authorize_endpoint
    )
    application.post("/oauth2/token", status_code=200, tags=["Auth"])(oauth2_token_endpoint)
    application.post("/oauth2/revoke", status_code=200, tags=["Auth"])(revoke_oauth_token)
    application.websocket("/api/v2/data/real_time")(stream_real_time_v2)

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
                or clean_path in ("api", "oauth2", "health", "docs", "redoc", "openapi.json")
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
