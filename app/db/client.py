"""Reusable Supabase client factory, async execution wrappers, and sanitized error classification."""

import asyncio
from collections.abc import Callable
from functools import lru_cache
import logging
from typing import Any, TypeVar

import httpx
from postgrest.exceptions import APIError
from supabase import Client, create_client

from app.core.config import Settings, get_settings
from app.core.logging import redact_sensitive_text
from app.db.exceptions import (
    ConcurrentFinalizationError,
    DatabaseOperationError,
    DatabaseTimeoutError,
    DatabaseUnavailableError,
    DuplicateFinalizationError,
    InvalidPersistencePayloadError,
    MockResultsPersistenceError,
    RecordNotFoundError,
    ScanOwnershipError,
)

logger = logging.getLogger(__name__)

_T = TypeVar("_T")


@lru_cache(maxsize=4)
def _cached_supabase_client(supabase_url: str, service_role_key: str) -> Client:
    """Create and cache a Supabase client keyed by credentials."""
    return create_client(supabase_url, service_role_key)


def clear_supabase_client_cache() -> None:
    """Clear the cached Supabase client instances (primarily for tests)."""
    _cached_supabase_client.cache_clear()


def create_supabase_client(settings: Settings) -> Client:
    """Validate server-side credentials and initialize a Supabase client."""
    if not settings.supabase_url or not settings.supabase_service_role_key:
        raise DatabaseUnavailableError(
            "Supabase server-side credentials (SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY) are not configured."
        )

    try:
        return _cached_supabase_client(
            settings.supabase_url,
            settings.supabase_service_role_key,
        )
    except Exception as exc:  # pragma: no cover - defensive wrapper
        logger.error("Supabase client initialization failed: %s", redact_sensitive_text(str(exc)))
        raise DatabaseUnavailableError("Failed to initialize Supabase client.") from exc


def get_supabase_client(settings: Settings | None = None) -> Client:
    """Return a configured server-side Supabase client."""
    resolved = settings or get_settings()
    return create_supabase_client(resolved)


def _is_timeout_exception(exc: BaseException) -> bool:
    """Detect transport/lock/statement timeout errors without relying on fragile string formatting."""
    if isinstance(exc, (TimeoutError, httpx.TimeoutException)):
        return True
    lowered = str(exc).lower()
    return "timed out" in lowered or "timeout" in lowered


def _is_network_transport_exception(exc: BaseException) -> bool:
    """Detect transient transport interruptions where RPC commit status may be uncertain."""
    if isinstance(exc, (TimeoutError, httpx.HTTPError, ConnectionError, OSError)):
        return True
    return _is_timeout_exception(exc)


def _translate_rpc_api_error(operation: str, exc: APIError) -> Exception:
    """Translate PostgreSQL / PostgREST APIError into typed, sanitized domain errors."""
    code = str(getattr(exc, "code", "") or "")
    message = redact_sensitive_text(str(getattr(exc, "message", "") or str(exc)))
    upper_msg = message.upper()

    if "PROVENANCE_FORBIDDEN" in upper_msg:
        return MockResultsPersistenceError(
            "Synthetic or mock scan results cannot be persisted as production reports."
        )
    if "OWNERSHIP_MISMATCH" in upper_msg:
        return ScanOwnershipError()
    if "RECORD_NOT_FOUND" in upper_msg:
        return RecordNotFoundError("Target scan record was not found.")
    if "DUPLICATE_FINALIZATION" in upper_msg or "INVALID_STATE" in upper_msg:
        return DuplicateFinalizationError("Scan has already been finalized or contains prior report state.")
    if code == "55P03" or "LOCK_NOT_AVAILABLE" in upper_msg or "CONCURRENT" in upper_msg:
        return ConcurrentFinalizationError()
    if code in {"57014", "57P01"} or "STATEMENT TIMEOUT" in upper_msg:
        return DatabaseTimeoutError(f"Database operation '{operation}' timed out.")
    if (
        "INVALID_PAYLOAD" in upper_msg
        or code in {"23514", "23502", "22P02", "23503", "22023"}
    ):
        return InvalidPersistencePayloadError(
            f"Database rejected invalid persistence payload during '{operation}'."
        )
    return DatabaseOperationError(f"Database operation '{operation}' failed.")


def execute_db_query(operation: str, query_fn: Callable[[], Any]) -> list[dict[str, Any]]:
    """Execute a Supabase query callable and normalize PostgREST/transport errors."""
    try:
        response = query_fn()
    except APIError as exc:
        logger.error("Supabase API error during %s: %s", operation, redact_sensitive_text(str(exc)))
        raise DatabaseOperationError(f"Database operation '{operation}' failed.") from exc
    except Exception as exc:
        logger.error("Unexpected database error during %s: %s", operation, redact_sensitive_text(str(exc)))
        raise DatabaseOperationError(f"Database operation '{operation}' failed.") from exc

    data = getattr(response, "data", None)
    if data is None:
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return [data]
    return []


def execute_db_rpc(operation: str, rpc_fn: Callable[[], Any]) -> list[dict[str, Any]]:
    """Execute a Supabase RPC callable with structured, sanitized PostgreSQL error classification."""
    try:
        response = rpc_fn()
    except APIError as exc:
        logger.error("Supabase RPC API error during %s: %s", operation, redact_sensitive_text(str(exc)))
        raise _translate_rpc_api_error(operation, exc) from exc
    except Exception as exc:
        logger.error("Supabase RPC transport/runtime error during %s: %s", operation, redact_sensitive_text(str(exc)))
        if _is_timeout_exception(exc):
            raise DatabaseTimeoutError(f"Database RPC '{operation}' timed out.") from exc
        if _is_network_transport_exception(exc):
            raise DatabaseUnavailableError(
                f"Database RPC '{operation}' interrupted due to transport failure."
            ) from exc
        raise DatabaseOperationError(f"Database operation '{operation}' failed.") from exc

    data = getattr(response, "data", None)
    if data is None:
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return [data]
    return []


async def run_db_operation(operation_fn: Callable[[], _T]) -> _T:
    """Offload synchronous PostgREST/Supabase operations off the FastAPI asyncio event loop."""
    return await asyncio.to_thread(operation_fn)
