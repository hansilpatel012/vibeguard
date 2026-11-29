"""FastAPI dependencies for persistence, job management, playground analysis, and rate limits."""

from fastapi import Depends, Request

from app.core.auth import AuthenticatedUser, get_current_user
from app.core.config import Settings, get_settings
from app.core.exceptions import RateLimitExceededError
from app.core.rate_limit import SlidingWindowRateLimiter
from app.db.client import get_supabase_client
from app.db.report_persistence import ReportPersistenceService
from app.scoring import build_scoring_policy_from_settings
from app.services.job_manager import ScanJobManager
from app.services.playground_service import PlaygroundService


def get_report_persistence_service(
    settings: Settings = Depends(get_settings),
) -> ReportPersistenceService:
    """Return transactional Supabase report persistence service configured for current settings."""
    client = get_supabase_client(settings)
    policy = build_scoring_policy_from_settings(settings)
    return ReportPersistenceService(client, policy=policy)


def get_job_manager(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> ScanJobManager:
    """Return the app-scoped bounded ScanJobManager."""
    manager: ScanJobManager | None = getattr(request.app.state, "scan_job_manager", None)
    if manager is None:
        manager = ScanJobManager(settings)
        request.app.state.scan_job_manager = manager
    return manager


def get_playground_service(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> PlaygroundService:
    """Return the app-scoped bounded PlaygroundService."""
    service: PlaygroundService | None = getattr(request.app.state, "playground_service", None)
    if service is None:
        service = PlaygroundService(settings)
        request.app.state.playground_service = service
    return service


def _get_user_rate_limiter(request: Request, settings: Settings) -> SlidingWindowRateLimiter:
    limiter: SlidingWindowRateLimiter | None = getattr(
        request.app.state, "user_rate_limiter", None
    )
    if limiter is None:
        limiter = SlidingWindowRateLimiter(
            window_seconds=60.0,
            max_entries=settings.rate_limit_max_entries,
        )
        request.app.state.user_rate_limiter = limiter
    return limiter


def enforce_scan_rate_limit(
    request: Request,
    current_user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> None:
    """Enforce per-user rate limit on POST /scan."""
    limiter = _get_user_rate_limiter(request, settings)
    allowed, retry_after = limiter.check_and_consume(
        f"scan:{current_user.user_id}",
        limit=settings.rate_limit_scan_per_minute,
    )
    if not allowed:
        raise RateLimitExceededError(retry_after_seconds=retry_after)


def enforce_playground_rate_limit(
    request: Request,
    current_user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> None:
    """Enforce per-user rate limit on POST /playground."""
    limiter = _get_user_rate_limiter(request, settings)
    allowed, retry_after = limiter.check_and_consume(
        f"playground:{current_user.user_id}",
        limit=settings.rate_limit_playground_per_minute,
    )
    if not allowed:
        raise RateLimitExceededError(retry_after_seconds=retry_after)


def enforce_read_rate_limit(
    request: Request,
    current_user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> None:
    """Enforce per-user rate limit on scan status, report, and history read endpoints."""
    limiter = _get_user_rate_limiter(request, settings)
    allowed, retry_after = limiter.check_and_consume(
        f"read:{current_user.user_id}",
        limit=settings.rate_limit_read_per_minute,
    )
    if not allowed:
        raise RateLimitExceededError(retry_after_seconds=retry_after)
