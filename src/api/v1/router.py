from fastapi import APIRouter

from src.api.v1 import auth, backup, e2ee, heart_rate, media, settings, sync

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(auth.router)
api_v1_router.include_router(sync.router)
api_v1_router.include_router(backup.router)
api_v1_router.include_router(media.router)
api_v1_router.include_router(settings.router)
api_v1_router.include_router(heart_rate.router)
api_v1_router.include_router(e2ee.router)
