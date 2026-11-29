"""Central APIRouter aggregator preserving modular route composition at root paths."""

from fastapi import APIRouter

from app.api.routes.health import router as health_router
from app.api.routes.playground import router as playground_router
from app.api.routes.scans import router as scans_router

api_router = APIRouter()
api_router.include_router(health_router)
api_router.include_router(scans_router)
api_router.include_router(playground_router)
