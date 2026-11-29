"""Root and health endpoints for Phase 1."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
from app.schemas.health import HealthResponse, RootResponse

router = APIRouter(tags=["System"])


@router.get("/", response_model=RootResponse, summary="Service overview")
def read_root(settings: Settings = Depends(get_settings)) -> RootResponse:
    """Return basic service metadata and navigation links."""
    return RootResponse(
        service=settings.app_name,
        version=settings.app_version,
        status="ok",
        docs_url="/docs",
        health_url="/health",
    )


@router.get("/health", response_model=HealthResponse, summary="Backend health check")
def health_check(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Return backend liveness and non-sensitive environment readiness."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        database_configured=settings.supabase_configured,
        timestamp=datetime.now(timezone.utc),
    )
