"""Secure static GitHub repository ingestion service (Phase 3)."""

from app.ingestion.downloader import RepositoryDownloader
from app.ingestion.exceptions import (
    ConcurrencyLimitError,
    DownloadSizeLimitError,
    FileReadLimitError,
    GitHubAPIError,
    GitHubRateLimitError,
    IngestionError,
    IngestionTimeoutError,
    InvalidRepositoryURLError,
    PrivateRepositoryError,
    RepositoryNotFoundError,
    UnsafeArchiveError,
    UnsafeRedirectError,
)
from app.ingestion.file_discovery import (
    DiscoveryResult,
    classify_relative_path,
    discover_repository_files,
    read_source_file_safely,
)
from app.ingestion.github_client import (
    TRUSTED_GITHUB_REDIRECT_HOSTS,
    GitHubIngestionClient,
    prepare_redirect_headers,
    validate_trusted_redirect_url,
)
from app.ingestion.manifest import build_repository_manifest
from app.ingestion.service import IngestionService, IngestionSession
from app.ingestion.url_validator import validate_commit_sha, validate_github_repo_url
from app.ingestion.zip_extractor import ExtractionStats, extract_archive_safely

__all__ = [
    "ConcurrencyLimitError",
    "DiscoveryResult",
    "DownloadSizeLimitError",
    "ExtractionStats",
    "FileReadLimitError",
    "GitHubAPIError",
    "GitHubIngestionClient",
    "GitHubRateLimitError",
    "IngestionError",
    "IngestionService",
    "IngestionSession",
    "IngestionTimeoutError",
    "InvalidRepositoryURLError",
    "PrivateRepositoryError",
    "RepositoryDownloader",
    "RepositoryNotFoundError",
    "TRUSTED_GITHUB_REDIRECT_HOSTS",
    "UnsafeArchiveError",
    "UnsafeRedirectError",
    "build_repository_manifest",
    "classify_relative_path",
    "discover_repository_files",
    "extract_archive_safely",
    "prepare_redirect_headers",
    "read_source_file_safely",
    "validate_commit_sha",
    "validate_github_repo_url",
    "validate_trusted_redirect_url",
]
