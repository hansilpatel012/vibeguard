"""FastAPI application factory and ASGI entry point (single-worker job manager mode)."""

from contextlib import asynccontextmanager
import logging
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.router import api_router
from app.core.auth import SupabaseJWTVerifier
from app.core.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging
from app.core.middleware import (
    CorrelationIdMiddleware,
    MaxRequestBodySizeMiddleware,
    PreAuthRateLimitMiddleware,
)
from app.core.rate_limit import SlidingWindowRateLimiter
from app.db.client import get_supabase_client
from app.db.report_persistence import ReportPersistenceService
from app.schemas.common import ErrorResponse
from app.scoring import build_scoring_policy_from_settings
from app.services.job_manager import ScanJobManager
from app.services.playground_service import PlaygroundService

logger = logging.getLogger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the VibeGuard FastAPI application.

    Note: Because ScanJobManager coordinates bounded jobs in memory, deploy this FastAPI app
    as a single ASGI worker process (`uvicorn app.main:app --workers 1`).
    """
    resolved_settings = settings or get_settings()
    configure_logging(resolved_settings.log_level)

    jwt_verifier = SupabaseJWTVerifier(resolved_settings)
    user_rate_limiter = SlidingWindowRateLimiter(
        window_seconds=60.0,
        max_entries=resolved_settings.rate_limit_max_entries,
    )
    pre_auth_rate_limiter = SlidingWindowRateLimiter(
        window_seconds=60.0,
        max_entries=resolved_settings.rate_limit_max_entries,
    )
    scan_job_manager = ScanJobManager(resolved_settings)
    playground_service = PlaygroundService(resolved_settings)

    @asynccontextmanager
    async def lifespan(current_app: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "Starting %s v%s in %s mode (supabase_configured=%s, recover_stale_jobs=%s)",
            resolved_settings.app_name,
            resolved_settings.app_version,
            resolved_settings.app_env,
            resolved_settings.supabase_configured,
            resolved_settings.recover_stale_jobs_on_startup,
        )
        recovery_persistence: ReportPersistenceService | None = None
        if (
            resolved_settings.recover_stale_jobs_on_startup
            and resolved_settings.supabase_configured
        ):
            try:
                client = get_supabase_client(resolved_settings)
                policy = build_scoring_policy_from_settings(resolved_settings)
                recovery_persistence = ReportPersistenceService(client, policy=policy)
            except Exception as exc:
                logger.warning("Startup stale-job recovery client setup skipped: %s", type(exc).__name__)

        await current_app.state.scan_job_manager.start(
            recovery_persistence=recovery_persistence
        )
        try:
            yield
        finally:
            await current_app.state.scan_job_manager.shutdown()
            logger.info("Shutting down %s", resolved_settings.app_name)

    app = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.app_version,
        description=(
            "VibeGuard AI-assisted static security analysis platform backend. "
            "Never executes analyzed repository code."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
        responses={
            422: {"model": ErrorResponse, "description": "Validation Error"},
            500: {"model": ErrorResponse, "description": "Internal Server Error"},
        },
    )

    app.state.jwt_verifier = jwt_verifier
    app.state.user_rate_limiter = user_rate_limiter
    app.state.pre_auth_rate_limiter = pre_auth_rate_limiter
    app.state.scan_job_manager = scan_job_manager
    app.state.playground_service = playground_service

    if settings is not None:
        app.dependency_overrides[get_settings] = lambda: resolved_settings

    allow_credentials = "*" not in resolved_settings.cors_allowed_origins

    # Register innermost -> outermost so CORSMiddleware and CorrelationIdMiddleware wrap all errors.
    app.add_middleware(
        MaxRequestBodySizeMiddleware,
        max_bytes=resolved_settings.max_request_body_bytes,
    )
    app.add_middleware(
        PreAuthRateLimitMiddleware,
        limiter=pre_auth_rate_limiter,
        limit_per_minute=resolved_settings.rate_limit_pre_auth_per_minute,
        trust_proxy_headers=resolved_settings.trust_proxy_headers,
    )
    app.add_middleware(CorrelationIdMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_allowed_origins,
        allow_credentials=allow_credentials,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Accept",
            "X-Requested-With",
            "Idempotency-Key",
            "X-Request-ID",
        ],
        expose_headers=["X-Request-ID", "Retry-After"],
    )

    register_exception_handlers(app)
    app.include_router(api_router)
    return app


app = create_app()
