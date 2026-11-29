"""Sanitized exceptions for Phase 3 repository ingestion."""

from fastapi import status

from app.core.exceptions import VibeGuardError


class IngestionError(VibeGuardError):
    """Base error for repository ingestion failures."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "INGESTION_ERROR",
        status_code: int = status.HTTP_400_BAD_REQUEST,
    ) -> None:
        super().__init__(message, error_code=error_code, status_code=status_code)


class InvalidRepositoryURLError(IngestionError):
    """Raised when a submitted GitHub repository URL fails strict validation."""

    def __init__(self, message: str = "Invalid GitHub repository URL.") -> None:
        super().__init__(
            message,
            error_code="INVALID_REPOSITORY_URL",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )


class RepositoryNotFoundError(IngestionError):
    """Raised when the target GitHub repository or revision does not exist."""

    def __init__(self, message: str = "GitHub repository or revision was not found.") -> None:
        super().__init__(
            message,
            error_code="REPOSITORY_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )


class PrivateRepositoryError(IngestionError):
    """Raised when a repository is private or requires unauthorized access."""

    def __init__(
        self, message: str = "Private repositories are outside the supported scope."
    ) -> None:
        super().__init__(
            message,
            error_code="PRIVATE_REPOSITORY_UNSUPPORTED",
            status_code=status.HTTP_403_FORBIDDEN,
        )


class GitHubRateLimitError(IngestionError):
    """Raised when GitHub API rate limits prevent metadata or archive retrieval."""

    def __init__(self, message: str = "GitHub API rate limit exceeded. Try again later.") -> None:
        super().__init__(
            message,
            error_code="GITHUB_RATE_LIMIT",
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        )


class GitHubAPIError(IngestionError):
    """Raised on upstream GitHub API transport, timeout, or invalid response errors."""

    def __init__(self, message: str = "GitHub API request failed.") -> None:
        super().__init__(
            message,
            error_code="GITHUB_API_ERROR",
            status_code=status.HTTP_502_BAD_GATEWAY,
        )


class UnsafeRedirectError(IngestionError):
    """Raised when a redirect targets an untrusted host, scheme, port, or loop."""

    def __init__(self, message: str = "Redirect target rejected by security policy.") -> None:
        super().__init__(
            message,
            error_code="UNSAFE_REDIRECT",
            status_code=status.HTTP_502_BAD_GATEWAY,
        )


class DownloadSizeLimitError(IngestionError):
    """Raised when repository archive download exceeds configured size limits."""

    def __init__(self, message: str = "Repository download exceeded maximum allowed size.") -> None:
        super().__init__(
            message,
            error_code="DOWNLOAD_LIMIT_EXCEEDED",
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
        )


class UnsafeArchiveError(IngestionError):
    """Raised when a ZIP archive violates path, symlink, integrity, or bomb limits."""

    def __init__(self, message: str = "Repository archive failed security validation.") -> None:
        super().__init__(
            message,
            error_code="UNSAFE_ARCHIVE",
            status_code=status.HTTP_400_BAD_REQUEST,
        )


class FileReadLimitError(IngestionError):
    """Raised when reading an individual source file fails safety or size checks."""

    def __init__(self, message: str = "Source file failed safe reading validation.") -> None:
        super().__init__(
            message,
            error_code="UNSAFE_SOURCE_FILE",
            status_code=status.HTTP_400_BAD_REQUEST,
        )


class IngestionTimeoutError(IngestionError):
    """Raised when total repository ingestion exceeds the configured deadline."""

    def __init__(self, message: str = "Repository ingestion timed out.") -> None:
        super().__init__(
            message,
            error_code="INGESTION_TIMEOUT",
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
        )


class ConcurrencyLimitError(IngestionError):
    """Raised when concurrent repository downloads exceed capacity."""

    def __init__(
        self, message: str = "Too many concurrent repository downloads. Please retry shortly."
    ) -> None:
        super().__init__(
            message,
            error_code="CONCURRENCY_LIMIT_EXCEEDED",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
