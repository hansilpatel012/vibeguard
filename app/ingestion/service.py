"""Phase 3 repository ingestion orchestration service with Supabase lifecycle tracking."""

import asyncio
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import os
from pathlib import Path
import shutil
import stat
import tempfile
import threading
import time
from typing import Any
from uuid import UUID

import httpx

from app.core.config import Settings, get_settings
from app.core.logging import redact_sensitive_text
from app.db.models import ScanLogCreateRecord, ScanUpdateRecord
from app.db.repositories.scan_logs import ScanLogsRepository
from app.db.repositories.scans import ScansRepository
from app.ingestion.downloader import RepositoryDownloader
from app.ingestion.exceptions import IngestionError, IngestionTimeoutError
from app.ingestion.file_discovery import discover_repository_files, read_source_file_safely
from app.ingestion.github_client import GitHubIngestionClient
from app.ingestion.manifest import build_repository_manifest
from app.ingestion.url_validator import validate_github_repo_url
from app.ingestion.zip_extractor import extract_archive_safely
from app.schemas.common import ScanStatus
from app.schemas.repository import RepositoryManifest

logger = logging.getLogger(__name__)


def _handle_remove_readonly(func: Callable[[str], Any], path: str, _exc: Any) -> None:
    """Ensure read-only files inside temp directories can be removed on Windows."""
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def _cleanup_directory_safely(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path, onexc=_handle_remove_readonly)


async def _run_cancellable_thread(
    fn: Callable[..., Any],
    *args: Any,
    cancel_event: threading.Event,
    **kwargs: Any,
) -> Any:
    """Run blocking extraction/discovery in a worker thread without leaking writes on cancel."""
    loop = asyncio.get_running_loop()
    future = loop.run_in_executor(None, lambda: fn(*args, cancel_event=cancel_event, **kwargs))
    try:
        return await asyncio.shield(future)
    except BaseException:
        cancel_event.set()
        try:
            await future
        except BaseException:
            pass
        raise


@dataclass
class IngestionSession:
    """Active isolated repository workspace handed to downstream scanner consumers."""

    manifest: RepositoryManifest
    workspace_root: Path
    max_file_bytes: int
    is_synthetic: bool = False

    def read_file(self, relative_path: str) -> str:
        """Safely read a repository source file as UTF-8 text."""
        content, _had_replacement = read_source_file_safely(
            self.workspace_root,
            relative_path,
            max_bytes=self.max_file_bytes,
        )
        return content

    def read_file_with_status(self, relative_path: str) -> tuple[str, bool]:
        """Safely read a repository source file and report encoding replacement status."""
        return read_source_file_safely(
            self.workspace_root,
            relative_path,
            max_bytes=self.max_file_bytes,
        )


class IngestionService:
    """Coordinates secure repository ingestion and Supabase scan lifecycle updates."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        scans_repo: ScansRepository | None = None,
        scan_logs_repo: ScanLogsRepository | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        acquire_timeout_seconds: float | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._scans_repo = scans_repo
        self._scan_logs_repo = scan_logs_repo
        self._transport = transport
        self._download_semaphore = asyncio.Semaphore(self._settings.max_concurrent_downloads)
        self._downloader = RepositoryDownloader(
            self._settings,
            semaphore=self._download_semaphore,
            acquire_timeout_seconds=acquire_timeout_seconds,
        )

    def _update_scan_status(
        self,
        scan_id: UUID | None,
        *,
        status: ScanStatus,
        completed_at: datetime | None = None,
    ) -> None:
        if scan_id is None or self._scans_repo is None:
            return
        try:
            self._scans_repo.update(
                scan_id,
                ScanUpdateRecord(status=status, completed_at=completed_at),
            )
        except Exception as exc:
            logger.warning(
                "Failed to update scan %s status to %s: %s",
                scan_id,
                status.value,
                redact_sensitive_text(str(exc)),
            )

    def _write_scan_log(
        self,
        scan_id: UUID | None,
        *,
        status: str,
        message: str,
    ) -> None:
        if scan_id is None or self._scan_logs_repo is None:
            return
        try:
            self._scan_logs_repo.create(
                ScanLogCreateRecord(
                    scan_id=scan_id,
                    stage="ingestion",
                    status=status,
                    sanitized_message=redact_sensitive_text(message),
                )
            )
        except Exception as exc:
            logger.warning(
                "Failed to write ingestion log for scan %s: %s",
                scan_id,
                redact_sensitive_text(str(exc)),
            )

    @asynccontextmanager
    async def ingest_repository(
        self,
        repo_url: str,
        *,
        scan_id: UUID | None = None,
    ) -> AsyncIterator[IngestionSession]:
        """Validate, download, extract, and classify a GitHub repo inside an isolated workspace."""
        started = time.monotonic()
        temp_dir = Path(tempfile.mkdtemp(prefix="vibeguard_ingest_"))
        archive_path = temp_dir / "repository.zip"
        extract_dir = temp_dir / "repo"
        cancel_event = threading.Event()

        self._update_scan_status(scan_id, status=ScanStatus.INGESTING)
        self._write_scan_log(
            scan_id,
            status="started",
            message="Starting secure repository ingestion.",
        )

        try:
            try:
                async with asyncio.timeout(self._settings.ingestion_deadline_seconds):
                    validated_repo = validate_github_repo_url(repo_url)

                    async with GitHubIngestionClient(
                        self._settings,
                        transport=self._transport,
                    ) as github_client:
                        metadata = await github_client.fetch_metadata(validated_repo)
                        downloaded_bytes = await self._downloader.download_zipball(
                            github_client,
                            validated_repo,
                            metadata.commit_sha,
                            archive_path,
                        )

                    max_extracted_bytes = self._settings.max_extracted_size_mb * 1024 * 1024
                    extraction_stats = await _run_cancellable_thread(
                        extract_archive_safely,
                        archive_path,
                        extract_dir,
                        max_extracted_bytes=max_extracted_bytes,
                        max_archive_entries=self._settings.max_archive_entries,
                        cancel_event=cancel_event,
                    )
                    # Remove raw ZIP archive promptly once extracted to minimize disk footprint
                    archive_path.unlink(missing_ok=True)

                    max_file_bytes = self._settings.max_scanned_file_size_kb * 1024
                    discovery = await _run_cancellable_thread(
                        discover_repository_files,
                        extract_dir,
                        max_scanned_file_bytes=max_file_bytes,
                        cancel_event=cancel_event,
                    )

                    duration = time.monotonic() - started
                    manifest = build_repository_manifest(
                        metadata=metadata,
                        downloaded_bytes=downloaded_bytes,
                        extraction_stats=extraction_stats,
                        discovery=discovery,
                        ingestion_duration_seconds=duration,
                    )

                    self._write_scan_log(
                        scan_id,
                        status="completed",
                        message=(
                            f"Ingested {metadata.full_name}@{metadata.commit_sha[:12]}: "
                            f"{manifest.eligible_file_count} eligible files, "
                            f"{manifest.skipped_file_count} skipped."
                        ),
                    )
            except TimeoutError as exc:
                err = IngestionTimeoutError(
                    f"Repository ingestion exceeded {self._settings.ingestion_deadline_seconds}s deadline."
                )
                self._update_scan_status(
                    scan_id,
                    status=ScanStatus.FAILED,
                    completed_at=datetime.now(timezone.utc),
                )
                self._write_scan_log(scan_id, status="failed", message=err.message)
                raise err from exc
            except asyncio.CancelledError:
                self._update_scan_status(
                    scan_id,
                    status=ScanStatus.FAILED,
                    completed_at=datetime.now(timezone.utc),
                )
                self._write_scan_log(
                    scan_id,
                    status="failed",
                    message="Repository ingestion was cancelled.",
                )
                raise
            except IngestionError as exc:
                self._update_scan_status(
                    scan_id,
                    status=ScanStatus.FAILED,
                    completed_at=datetime.now(timezone.utc),
                )
                self._write_scan_log(scan_id, status="failed", message=exc.message)
                raise
            except Exception as exc:
                sanitized = redact_sensitive_text(str(exc))
                logger.exception("Unexpected repository ingestion failure: %s", sanitized)
                self._update_scan_status(
                    scan_id,
                    status=ScanStatus.FAILED,
                    completed_at=datetime.now(timezone.utc),
                )
                self._write_scan_log(
                    scan_id,
                    status="failed",
                    message="Repository ingestion failed due to an unexpected internal error.",
                )
                raise IngestionError("Repository ingestion failed unexpectedly.") from exc

            yield IngestionSession(
                manifest=manifest,
                workspace_root=extract_dir,
                max_file_bytes=max_file_bytes,
                is_synthetic=(self._transport is not None),
            )
        finally:
            cancel_event.set()
            _cleanup_directory_safely(temp_dir)
