"""Custom exceptions and sanitized FastAPI exception handlers."""

import logging
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import redact_sensitive_text
from app.schemas.common import ErrorResponse

logger = logging.getLogger(__name__)


class VibeGuardError(Exception):
    """Base application exception with a sanitized API error contract."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "VIBEGUARD_ERROR",
        status_code: int = status.HTTP_400_BAD_REQUEST,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = redact_sensitive_text(message)
        self.error_code = error_code
        self.status_code = status_code
        self.headers = dict(headers) if headers else None


class AuthenticationError(VibeGuardError):
    """Raised when Bearer authentication is missing, malformed, expired, or fails signature verification."""

    def __init__(
        self,
        message: str = "Authentication credentials are missing or invalid.",
        *,
        error_code: str = "AUTHENTICATION_REQUIRED",
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Bearer"},
        )


class AuthenticationUnavailableError(VibeGuardError):
    """Raised when trusted authentication verification infrastructure is unavailable."""

    def __init__(
        self,
        message: str = "Authentication provider is currently unavailable.",
    ) -> None:
        super().__init__(
            message,
            error_code="AUTH_PROVIDER_UNAVAILABLE",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


class RateLimitExceededError(VibeGuardError):
    """Raised when a client exceeds bounded request rate limits."""

    def __init__(
        self,
        *,
        retry_after_seconds: int = 60,
        message: str = "Rate limit exceeded. Please retry after the cooldown period.",
    ) -> None:
        retry_str = str(max(1, retry_after_seconds))
        super().__init__(
            message,
            error_code="RATE_LIMIT_EXCEEDED",
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": retry_str},
        )


class QueueCapacityError(VibeGuardError):
    """Raised when global queue or per-user concurrency limits prevent job admission."""

    def __init__(
        self,
        message: str = "Scan concurrency or queue limit reached. Please retry shortly.",
        *,
        error_code: str = "SCAN_CAPACITY_EXCEEDED",
        retry_after_seconds: int = 15,
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(max(1, retry_after_seconds))},
        )


class PayloadTooLargeError(VibeGuardError):
    """Raised when an HTTP request body exceeds configured byte limits."""

    def __init__(
        self,
        message: str = "Request payload exceeds the maximum allowed byte limit.",
    ) -> None:
        super().__init__(
            message,
            error_code="REQUEST_BODY_TOO_LARGE",
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
        )


def _sanitize_validation_errors(errors: list[Any]) -> list[dict[str, Any]]:
    """Strip raw rejected inputs and redact any sensitive snippets from Pydantic validation errors."""
    sanitized: list[dict[str, Any]] = []
    for err in errors:
        # Never expose raw rejected 'input', submitted source code, or tokens in error responses.
        clean_loc = [
            item if isinstance(item, int) else redact_sensitive_text(str(item))
            for item in err.get("loc", ())
        ]
        sanitized.append(
            {
                "loc": clean_loc,
                "msg": redact_sensitive_text(str(err.get("msg", "Invalid value."))),
                "type": str(err.get("type", "value_error")),
            }
        )
    return sanitized


def register_exception_handlers(app: FastAPI) -> None:
    """Attach sanitized exception handlers to the FastAPI application."""

    @app.exception_handler(VibeGuardError)
    async def handle_vibeguard_error(_request: Request, exc: VibeGuardError) -> JSONResponse:
        payload = ErrorResponse(error_code=exc.error_code, message=exc.message)
        return JSONResponse(
            status_code=exc.status_code,
            content=payload.model_dump(),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        payload = ErrorResponse(
            error_code="VALIDATION_ERROR",
            message="Request validation failed.",
            details=_sanitize_validation_errors(exc.errors()),
        )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content=payload.model_dump(),
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        _request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        detail = exc.detail if isinstance(exc.detail, str) else "HTTP request failed."
        payload = ErrorResponse(
            error_code=f"HTTP_{exc.status_code}",
            message=redact_sensitive_text(detail),
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=payload.model_dump(),
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_exception(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled backend exception: %s", redact_sensitive_text(str(exc)))
        payload = ErrorResponse(
            error_code="INTERNAL_SERVER_ERROR",
            message="An unexpected internal error occurred.",
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=payload.model_dump(),
        )
