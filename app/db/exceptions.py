"""Database-specific exceptions with sanitized error messages."""

from fastapi import status

from app.core.exceptions import VibeGuardError


class DatabaseError(VibeGuardError):
    """Base error for Supabase / PostgreSQL persistence failures."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "DATABASE_ERROR",
        status_code: int = status.HTTP_503_SERVICE_UNAVAILABLE,
    ) -> None:
        super().__init__(message, error_code=error_code, status_code=status_code)


class DatabaseUnavailableError(DatabaseError):
    """Raised when Supabase is unconfigured or cannot be initialized."""

    def __init__(self, message: str = "Database service is currently unavailable.") -> None:
        super().__init__(
            message,
            error_code="DATABASE_UNAVAILABLE",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


class DatabaseOperationError(DatabaseError):
    """Raised when a Supabase query or mutation fails."""

    def __init__(
        self,
        message: str = "Database operation failed.",
        *,
        error_code: str = "DATABASE_OPERATION_FAILED",
        status_code: int = status.HTTP_502_BAD_GATEWAY,
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            status_code=status_code,
        )


class DatabaseTimeoutError(DatabaseError):
    """Raised when a Supabase query or RPC exceeds transport or lock timeouts."""

    def __init__(self, message: str = "Database operation timed out.") -> None:
        super().__init__(
            message,
            error_code="DATABASE_TIMEOUT",
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
        )


class UncertainPersistenceOutcomeError(DatabaseError):
    """Raised when an RPC commit status could not be confirmed after a transport failure."""

    def __init__(
        self,
        message: str = "Scan report persistence outcome could not be confirmed after a network interruption.",
    ) -> None:
        super().__init__(
            message,
            error_code="UNCERTAIN_PERSISTENCE_OUTCOME",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


class RecordNotFoundError(DatabaseError):
    """Raised when a requested database record does not exist."""

    def __init__(self, message: str = "Requested record was not found.") -> None:
        super().__init__(
            message,
            error_code="RECORD_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )


class ScanOwnershipError(DatabaseError):
    """Raised when the authenticated caller does not own the target scan record."""

    def __init__(self, message: str = "Caller is not authorized to access or finalize this scan.") -> None:
        super().__init__(
            message,
            error_code="SCAN_OWNERSHIP_MISMATCH",
            status_code=status.HTTP_403_FORBIDDEN,
        )


class DuplicateFinalizationError(DatabaseError):
    """Raised when attempting to finalize an already-finalized scan with different report content."""

    def __init__(self, message: str = "Scan has already been finalized with different report data.") -> None:
        super().__init__(
            message,
            error_code="DUPLICATE_FINALIZATION",
            status_code=status.HTTP_409_CONFLICT,
        )


class ConcurrentFinalizationError(DatabaseError):
    """Raised when concurrent finalization collides on row locking."""

    def __init__(self, message: str = "Concurrent finalization is already in progress for this scan.") -> None:
        super().__init__(
            message,
            error_code="CONCURRENT_FINALIZATION",
            status_code=status.HTTP_409_CONFLICT,
        )


class IdempotencyConflictError(DatabaseError):
    """Raised when an idempotency key is reused for a different scan request."""

    def __init__(self, message: str = "Idempotency key conflicts with an existing scan request.") -> None:
        super().__init__(
            message,
            error_code="IDEMPOTENCY_CONFLICT",
            status_code=status.HTTP_409_CONFLICT,
        )


class InvalidPersistencePayloadError(DatabaseError):
    """Raised when persistence inputs fail structural or database invariant checks."""

    def __init__(self, message: str = "Persistence payload failed validation.") -> None:
        super().__init__(
            message,
            error_code="INVALID_PERSISTENCE_PAYLOAD",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )


class MockResultsPersistenceError(VibeGuardError):
    """Raised when synthetic/mock scoring results are passed to production persistence."""

    def __init__(
        self,
        message: str = "Synthetic test scoring results cannot be persisted to production storage.",
    ) -> None:
        super().__init__(
            message,
            error_code="MOCK_RESULTS_PERSISTENCE_FORBIDDEN",
            status_code=status.HTTP_403_FORBIDDEN,
        )
