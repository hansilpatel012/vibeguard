"""Sanitized exceptions for scanner registration, context access, and orchestration."""

from fastapi import status

from app.core.exceptions import VibeGuardError


class ScannerError(VibeGuardError):
    """Base error for Phase 4 scanner framework failures."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "SCANNER_ERROR",
        status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR,
    ) -> None:
        super().__init__(message, error_code=error_code, status_code=status_code)


class DuplicateScannerError(ScannerError):
    """Raised when attempting to register a scanner ID that is already registered."""

    def __init__(self, scanner_id: str) -> None:
        super().__init__(
            f"Scanner '{scanner_id}' is already registered.",
            error_code="DUPLICATE_SCANNER",
            status_code=status.HTTP_409_CONFLICT,
        )


class InvalidScannerInterfaceError(ScannerError):
    """Raised when a scanner object does not implement the required VibeGuard contract."""

    def __init__(self, message: str = "Invalid scanner interface implementation.") -> None:
        super().__init__(
            message,
            error_code="INVALID_SCANNER_INTERFACE",
            status_code=status.HTTP_400_BAD_REQUEST,
        )


class MockScannerRejectedError(ScannerError):
    """Raised when a synthetic/mock scanner is submitted to a production registry."""

    def __init__(self, scanner_id: str) -> None:
        super().__init__(
            f"Mock scanner '{scanner_id}' cannot be registered in a production registry.",
            error_code="MOCK_SCANNER_REJECTED",
            status_code=status.HTTP_403_FORBIDDEN,
        )


class ScannerNotFoundError(ScannerError):
    """Raised when looking up an unregistered scanner ID."""

    def __init__(self, scanner_id: str) -> None:
        super().__init__(
            f"Scanner '{scanner_id}' is not registered.",
            error_code="SCANNER_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )


class ScannerCancelledError(ScannerError):
    """Raised cooperatively when a scanner or pipeline cancellation event is signaled."""

    def __init__(self, message: str = "Scanner execution was cancelled.") -> None:
        super().__init__(
            message,
            error_code="SCANNER_CANCELLED",
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
        )


class OrchestrationDeadlineError(ScannerError):
    """Raised when the overall scan orchestration pipeline exceeds its deadline."""

    def __init__(self, message: str = "Scan orchestration pipeline exceeded its deadline.") -> None:
        super().__init__(
            message,
            error_code="SCAN_PIPELINE_TIMEOUT",
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
        )
