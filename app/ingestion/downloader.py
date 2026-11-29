"""Streaming GitHub repository ZIP downloader with redirect, byte, and concurrency limits."""

import asyncio
import logging
from pathlib import Path
import zipfile

import httpx

from app.core.config import Settings
from app.core.logging import redact_sensitive_text
from app.ingestion.exceptions import (
    ConcurrencyLimitError,
    DownloadSizeLimitError,
    GitHubAPIError,
    GitHubRateLimitError,
    PrivateRepositoryError,
    RepositoryNotFoundError,
    UnsafeArchiveError,
    UnsafeRedirectError,
)
from app.ingestion.github_client import (
    GitHubIngestionClient,
    prepare_redirect_headers,
    validate_trusted_redirect_url,
)
from app.ingestion.url_validator import validate_commit_sha, validate_github_repo_url
from app.schemas.repository import ValidatedGitHubRepo

logger = logging.getLogger(__name__)

_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_STREAM_CHUNK_BYTES = 65536


class RepositoryDownloader:
    """Streams repository ZIP archives from trusted GitHub endpoints."""

    def __init__(
        self,
        settings: Settings,
        *,
        semaphore: asyncio.Semaphore | None = None,
        acquire_timeout_seconds: float | None = None,
    ) -> None:
        self._settings = settings
        self._semaphore = semaphore or asyncio.Semaphore(settings.max_concurrent_downloads)
        self._acquire_timeout = acquire_timeout_seconds
        self._max_download_bytes = settings.max_zip_download_size_mb * 1024 * 1024

    async def download_zipball(
        self,
        github_client: GitHubIngestionClient,
        repo: ValidatedGitHubRepo,
        commit_sha: str,
        dest_zip_path: Path,
        *,
        max_hops: int = 3,
    ) -> int:
        """Stream and validate a repository ZIP archive, returning total downloaded bytes."""
        validated_repo = validate_github_repo_url(repo.normalized_url)
        validated_sha = validate_commit_sha(commit_sha)
        zipball_url = (
            f"https://api.github.com/repos/{validated_repo.owner}/"
            f"{validated_repo.repo}/zipball/{validated_sha}"
        )

        try:
            if self._acquire_timeout is not None:
                async with asyncio.timeout(self._acquire_timeout):
                    await self._semaphore.acquire()
            else:
                await self._semaphore.acquire()
        except TimeoutError as exc:
            raise ConcurrencyLimitError() from exc

        try:
            return await self._stream_with_safe_redirects(
                github_client=github_client,
                repo=validated_repo,
                initial_url=zipball_url,
                dest_zip_path=dest_zip_path,
                max_hops=max_hops,
            )
        finally:
            self._semaphore.release()

    async def _stream_with_safe_redirects(
        self,
        *,
        github_client: GitHubIngestionClient,
        repo: ValidatedGitHubRepo,
        initial_url: str,
        dest_zip_path: Path,
        max_hops: int,
    ) -> int:
        current_url = initial_url
        current_headers = github_client.build_api_headers(accept="application/vnd.github+json")
        client = github_client.http_client

        for _ in range(max_hops + 1):
            try:
                async with client.stream("GET", current_url, headers=current_headers) as response:
                    if response.status_code in _REDIRECT_STATUS_CODES:
                        location = response.headers.get("location", "")
                        next_url = validate_trusted_redirect_url(location, current_url)
                        current_headers = prepare_redirect_headers(
                            current_headers, current_url, next_url
                        )
                        current_url = next_url
                        continue

                    self._raise_for_download_status(response, repo)
                    self._check_declared_content_length(response)
                    return await self._write_validated_stream(response, dest_zip_path)
            except (
                DownloadSizeLimitError,
                UnsafeRedirectError,
                UnsafeArchiveError,
                RepositoryNotFoundError,
                PrivateRepositoryError,
                GitHubRateLimitError,
                GitHubAPIError,
            ):
                self._cleanup_partial_file(dest_zip_path)
                raise
            except httpx.TimeoutException as exc:
                self._cleanup_partial_file(dest_zip_path)
                raise GitHubAPIError("Repository ZIP download timed out.") from exc
            except httpx.HTTPError as exc:
                self._cleanup_partial_file(dest_zip_path)
                logger.warning("ZIP download network error: %s", redact_sensitive_text(str(exc)))
                raise GitHubAPIError("Repository ZIP download failed due to a network error.") from exc
            except BaseException:
                self._cleanup_partial_file(dest_zip_path)
                raise

        self._cleanup_partial_file(dest_zip_path)
        raise UnsafeRedirectError("Exceeded maximum permitted redirect hops during download.")

    def _raise_for_download_status(
        self, response: httpx.Response, repo: ValidatedGitHubRepo
    ) -> None:
        status_code = response.status_code
        if status_code < 400:
            return
        if status_code == 404:
            raise RepositoryNotFoundError(
                f"Archive for '{repo.full_name}' at requested commit was not found."
            )
        if status_code in (403, 429):
            remaining = response.headers.get("x-ratelimit-remaining", "")
            if status_code == 429 or remaining == "0":
                raise GitHubRateLimitError()
            raise PrivateRepositoryError(
                f"Repository '{repo.full_name}' archive access is forbidden."
            )
        raise GitHubAPIError(f"Repository ZIP download failed with status {status_code}.")

    def _check_declared_content_length(self, response: httpx.Response) -> None:
        raw_len = response.headers.get("content-length")
        if raw_len is None:
            return
        try:
            declared = int(raw_len)
        except ValueError:
            return
        if declared > self._max_download_bytes:
            raise DownloadSizeLimitError(
                f"Archive Content-Length ({declared} bytes) exceeds limit of "
                f"{self._settings.max_zip_download_size_mb} MB."
            )

    async def _write_validated_stream(
        self, response: httpx.Response, dest_zip_path: Path
    ) -> int:
        dest_zip_path.parent.mkdir(parents=True, exist_ok=True)
        total_bytes = 0

        with open(dest_zip_path, "wb") as fh:
            async for chunk in response.aiter_bytes(chunk_size=_STREAM_CHUNK_BYTES):
                total_bytes += len(chunk)
                if total_bytes > self._max_download_bytes:
                    raise DownloadSizeLimitError(
                        f"Repository ZIP download exceeded limit of "
                        f"{self._settings.max_zip_download_size_mb} MB."
                    )
                fh.write(chunk)

        if total_bytes == 0 or not zipfile.is_zipfile(dest_zip_path):
            raise UnsafeArchiveError("Downloaded payload is not a valid ZIP archive.")

        return total_bytes

    @staticmethod
    def _cleanup_partial_file(path: Path) -> None:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
