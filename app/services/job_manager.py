"""Single-process bounded asyncio scan job manager with atomic admission and lifecycle safety."""

import asyncio
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
from typing import Any
from uuid import UUID

from app.core.config import Settings
from app.core.exceptions import QueueCapacityError
from app.core.logging import redact_sensitive_text
from app.db.client import execute_db_query, run_db_operation
from app.db.exceptions import (
    DuplicateFinalizationError,
    IdempotencyConflictError,
    UncertainPersistenceOutcomeError,
)
from app.db.models import ScanRecord
from app.db.report_persistence import ReportPersistenceService
from app.schemas.common import ScanStatus
from app.schemas.repository import validate_github_repo_url
from app.services.scan_pipeline import execute_internal_scan_pipeline

logger = logging.getLogger(__name__)

_NON_TERMINAL_STATUS_VALUES: tuple[str, ...] = (
    ScanStatus.PENDING.value,
    ScanStatus.INGESTING.value,
    ScanStatus.SCANNING.value,
    ScanStatus.SCORING.value,
    ScanStatus.ANALYZING.value,
)
_TERMINAL_STATUSES: frozenset[ScanStatus] = frozenset(
    {ScanStatus.COMPLETED, ScanStatus.PARTIAL, ScanStatus.FAILED}
)


@dataclass(frozen=True)
class _QueuedScanJob:
    scan_id: UUID
    owner_user_id: UUID
    repo_url: str
    allow_external_enrichment: bool
    persistence: ReportPersistenceService


@dataclass(frozen=True)
class ScanSubmissionResult:
    """Outcome of bounded, idempotent scan job admission."""

    scan: ScanRecord
    idempotent_replay: bool


PipelineRunner = Callable[
    [_QueuedScanJob, Settings],
    Awaitable[Any],
]


async def _default_pipeline_runner(job: _QueuedScanJob, settings: Settings) -> Any:
    return await execute_internal_scan_pipeline(
        job.repo_url,
        settings=settings,
        allow_external_enrichment=job.allow_external_enrichment,
        scan_id=job.scan_id,
        owner_user_id=job.owner_user_id,
        report_persistence=job.persistence,
        total_budget_seconds=float(settings.max_scan_execution_seconds),
    )


class ScanJobManager:
    """Single-process bounded asyncio job queue and worker pool for VibeGuard scans.

    Limitations:
    - In-memory queue and worker tracking do not survive process restarts or crashes.
    - Production deployments running this manager must enforce single-instance / single-worker
      ASGI execution (`uvicorn --workers 1`) until distributed durable queueing is introduced.
    - Both queued and running jobs for a user count toward `MAX_CONCURRENT_SCANS_PER_USER`.
    """

    def __init__(
        self,
        settings: Settings,
        *,
        pipeline_runner: PipelineRunner | None = None,
    ) -> None:
        self._settings = settings
        self._pipeline_runner = pipeline_runner or _default_pipeline_runner
        self._queue: asyncio.Queue[_QueuedScanJob | None] = asyncio.Queue(
            maxsize=settings.max_queued_jobs
        )
        self._lock = asyncio.Lock()
        self._workers: list[asyncio.Task[None]] = []
        self._active_scan_ids: set[UUID] = set()
        self._user_scans: dict[UUID, set[UUID]] = {}
        self._user_reservations: dict[UUID, int] = {}
        self._running_tasks: dict[UUID, asyncio.Task[Any]] = {}
        self._idempotency_fingerprints: OrderedDict[tuple[UUID, str], tuple[str, bool]] = OrderedDict()
        self._max_fingerprint_entries = max(256, settings.rate_limit_max_entries)
        self._started = False
        self._shutting_down = False

    @property
    def is_running(self) -> bool:
        """Return True while worker pool is active and accepting jobs."""
        return self._started and not self._shutting_down

    def active_counts(self) -> tuple[int, int]:
        """Return (queued_count, running_count) for telemetry and tests."""
        return self._queue.qsize(), len(self._running_tasks)

    async def start(
        self,
        *,
        recovery_persistence: ReportPersistenceService | None = None,
    ) -> None:
        """Start the bounded worker pool and optionally run conservative stale-job recovery."""
        async with self._lock:
            if self._started:
                return
            self._shutting_down = False
            self._started = True
            self._workers = [
                asyncio.create_task(self._worker_loop(idx), name=f"vibeguard-scan-worker-{idx}")
                for idx in range(self._settings.max_concurrent_scans)
            ]

        if self._settings.recover_stale_jobs_on_startup and recovery_persistence is not None:
            await self.recover_stale_scans(recovery_persistence)

    async def shutdown(self, *, drain_timeout_seconds: float = 5.0) -> None:
        """Cancel queued/active scan jobs cleanly on FastAPI shutdown and drain workers."""
        async with self._lock:
            if not self._started:
                return
            self._shutting_down = True
            running = list(self._running_tasks.values())
            workers = list(self._workers)

        for task in running:
            if not task.done():
                task.cancel()

        if running:
            await asyncio.wait(running, timeout=drain_timeout_seconds)

        # Wake every worker cleanly with sentinel values without blocking indefinitely
        while not self._queue.empty():
            try:
                discarded = self._queue.get_nowait()
                if discarded is not None:
                    await self._release_scan_tracking(discarded.owner_user_id, discarded.scan_id)
                self._queue.task_done()
            except asyncio.QueueEmpty:
                break

        for _ in workers:
            try:
                self._queue.put_nowait(None)
            except asyncio.QueueFull:
                break

        if workers:
            done, pending = await asyncio.wait(workers, timeout=drain_timeout_seconds)
            for worker in pending:
                worker.cancel()
            if pending:
                await asyncio.wait(pending, timeout=1.0)
            _ = done

        async with self._lock:
            self._workers.clear()
            self._started = False

    def _record_idempotency_fingerprint_locked(
        self,
        owner_user_id: UUID,
        idempotency_key: str,
        normalized_url: str,
        allow_external_enrichment: bool,
    ) -> None:
        cache_key = (owner_user_id, idempotency_key)
        self._idempotency_fingerprints[cache_key] = (normalized_url, allow_external_enrichment)
        self._idempotency_fingerprints.move_to_end(cache_key)
        while len(self._idempotency_fingerprints) > self._max_fingerprint_entries:
            self._idempotency_fingerprints.popitem(last=False)

    def _verify_idempotency_match(
        self,
        *,
        owner_user_id: UUID,
        idempotency_key: str,
        normalized_url: str,
        allow_external_enrichment: bool,
        existing_scan: ScanRecord,
    ) -> None:
        try:
            existing_norm = validate_github_repo_url(existing_scan.repo_url).normalized_url
        except ValueError:
            existing_norm = existing_scan.repo_url.strip()
        if existing_norm != normalized_url:
            raise IdempotencyConflictError(
                "Idempotency-Key was already used for a different repository URL."
            )

        cached = self._idempotency_fingerprints.get((owner_user_id, idempotency_key))
        if cached is not None:
            cached_url, cached_consent = cached
            if cached_url != normalized_url or cached_consent != allow_external_enrichment:
                raise IdempotencyConflictError(
                    "Idempotency-Key cannot be reused with different scan options or AI consent."
                )
        elif (
            isinstance(existing_scan.ai_coverage, dict)
            and self._settings.ai_allow_external_enrichment
            and "external_consent_granted" in existing_scan.ai_coverage
            and bool(existing_scan.ai_coverage["external_consent_granted"]) != allow_external_enrichment
        ):
            raise IdempotencyConflictError(
                "Idempotency-Key cannot be reused with a different external AI consent setting."
            )

    async def _release_scan_tracking(self, owner_user_id: UUID, scan_id: UUID) -> None:
        async with self._lock:
            self._active_scan_ids.discard(scan_id)
            self._running_tasks.pop(scan_id, None)
            user_set = self._user_scans.get(owner_user_id)
            if user_set is not None:
                user_set.discard(scan_id)
                if not user_set:
                    self._user_scans.pop(owner_user_id, None)

    async def submit_scan(
        self,
        *,
        owner_user_id: UUID,
        repo_url: str,
        allow_external_enrichment: bool,
        idempotency_key: str | None,
        persistence: ReportPersistenceService,
    ) -> ScanSubmissionResult:
        """Admit a scan atomically: prevent queue races, orphaned pending scans, and duplicate jobs."""
        normalized_url = validate_github_repo_url(repo_url).normalized_url
        cleaned_key = (
            idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None
        )

        # 1. Check existing idempotency match before consuming a new capacity slot
        if cleaned_key is not None:
            async with self._lock:
                cached = self._idempotency_fingerprints.get((owner_user_id, cleaned_key))
                if cached is not None:
                    cached_url, cached_consent = cached
                    if cached_url != normalized_url or cached_consent != allow_external_enrichment:
                        raise IdempotencyConflictError(
                            "Idempotency-Key cannot be reused with a different repository URL or AI consent."
                        )

            existing = await run_db_operation(
                lambda: persistence.scans_repo.get_by_idempotency_key(owner_user_id, cleaned_key)
            )
            if existing is not None:
                async with self._lock:
                    self._verify_idempotency_match(
                        owner_user_id=owner_user_id,
                        idempotency_key=cleaned_key,
                        normalized_url=normalized_url,
                        allow_external_enrichment=allow_external_enrichment,
                        existing_scan=existing,
                    )
                    self._record_idempotency_fingerprint_locked(
                        owner_user_id, cleaned_key, normalized_url, allow_external_enrichment
                    )
                return ScanSubmissionResult(scan=existing, idempotent_replay=True)

        # 2. Atomically reserve per-user & global queue capacity BEFORE DB insert
        async with self._lock:
            if not self._started or self._shutting_down:
                raise QueueCapacityError(
                    "Scan job manager is not accepting new scans.",
                    error_code="SCAN_QUEUE_UNAVAILABLE",
                )

            user_in_flight = len(self._user_scans.get(owner_user_id, ())) + self._user_reservations.get(
                owner_user_id, 0
            )
            if user_in_flight >= self._settings.max_concurrent_scans_per_user:
                raise QueueCapacityError(
                    "Per-user active or queued scan limit reached. Wait for existing scans to complete.",
                    error_code="USER_CONCURRENCY_LIMIT_EXCEEDED",
                )

            queued_plus_reserved = self._queue.qsize() + sum(self._user_reservations.values())
            if queued_plus_reserved >= self._settings.max_queued_jobs:
                raise QueueCapacityError(
                    "Global scan queue capacity is full. Please retry shortly.",
                    error_code="SCAN_QUEUE_FULL",
                )

            self._user_reservations[owner_user_id] = (
                self._user_reservations.get(owner_user_id, 0) + 1
            )

        reservation_held = True
        try:
            creation = await persistence.create_pending_scan(
                owner_user_id=owner_user_id,
                repo_url=normalized_url,
                idempotency_key=cleaned_key,
                scoring_version=self._settings.scoring_version,
            )

            if creation.idempotent_replay:
                async with self._lock:
                    assert cleaned_key is not None
                    self._verify_idempotency_match(
                        owner_user_id=owner_user_id,
                        idempotency_key=cleaned_key,
                        normalized_url=normalized_url,
                        allow_external_enrichment=allow_external_enrichment,
                        existing_scan=creation.scan,
                    )
                    self._record_idempotency_fingerprint_locked(
                        owner_user_id, cleaned_key, normalized_url, allow_external_enrichment
                    )
                return ScanSubmissionResult(scan=creation.scan, idempotent_replay=True)

            scan = creation.scan
            job = _QueuedScanJob(
                scan_id=scan.id,
                owner_user_id=owner_user_id,
                repo_url=normalized_url,
                allow_external_enrichment=allow_external_enrichment,
                persistence=persistence,
            )

            enqueue_failed = False
            async with self._lock:
                # Release reservation right as slot transitions cleanly into tracked queue state
                self._decrement_reservation_locked(owner_user_id)
                reservation_held = False

                if self._shutting_down or not self._started:
                    enqueue_failed = True
                elif scan.id in self._active_scan_ids:
                    return ScanSubmissionResult(scan=scan, idempotent_replay=True)
                else:
                    try:
                        self._queue.put_nowait(job)
                        self._active_scan_ids.add(scan.id)
                        self._user_scans.setdefault(owner_user_id, set()).add(scan.id)
                        if cleaned_key is not None:
                            self._record_idempotency_fingerprint_locked(
                                owner_user_id, cleaned_key, normalized_url, allow_external_enrichment
                            )
                    except asyncio.QueueFull:
                        enqueue_failed = True

            if enqueue_failed:
                # Safe compensating lifecycle handling so DB never keeps an orphaned pending scan
                try:
                    await persistence.mark_scan_failed(
                        scan_id=scan.id,
                        owner_user_id=owner_user_id,
                        message="Scan job could not be enqueued due to queue capacity or shutdown.",
                        scoring_version=self._settings.scoring_version,
                    )
                except Exception as comp_exc:
                    logger.warning(
                        "Compensating scan failure transition failed for %s: %s",
                        scan.id,
                        redact_sensitive_text(str(comp_exc)),
                    )
                raise QueueCapacityError(
                    "Scan job could not be scheduled at this time. Please retry shortly."
                )

            return ScanSubmissionResult(scan=scan, idempotent_replay=False)
        finally:
            if reservation_held:
                async with self._lock:
                    self._decrement_reservation_locked(owner_user_id)

    def _decrement_reservation_locked(self, owner_user_id: UUID) -> None:
        remaining = self._user_reservations.get(owner_user_id, 0) - 1
        if remaining <= 0:
            self._user_reservations.pop(owner_user_id, None)
        else:
            self._user_reservations[owner_user_id] = remaining

    async def _worker_loop(self, worker_idx: int) -> None:
        logger.debug("ScanJobManager worker %d started.", worker_idx)
        while True:
            job = await self._queue.get()
            if job is None:
                self._queue.task_done()
                break

            try:
                if self._shutting_down:
                    await self._safe_mark_interrupted(
                        job,
                        "Scan job aborted before execution because server shutdown is in progress.",
                    )
                    continue

                task = asyncio.create_task(
                    self._pipeline_runner(job, self._settings),
                    name=f"scan-{job.scan_id}",
                )
                async with self._lock:
                    self._running_tasks[job.scan_id] = task

                await asyncio.wait_for(
                    task,
                    timeout=float(self._settings.max_scan_execution_seconds),
                )
            except TimeoutError:
                logger.warning(
                    "Scan job %s exceeded max_scan_execution_seconds=%d.",
                    job.scan_id,
                    self._settings.max_scan_execution_seconds,
                )
                await self._safe_mark_interrupted(
                    job,
                    f"Scan exceeded maximum execution duration ({self._settings.max_scan_execution_seconds}s).",
                )
            except asyncio.CancelledError:
                await self._safe_mark_interrupted(
                    job,
                    "Scan job cancelled during backend shutdown.",
                )
                if not self._shutting_down:
                    raise
            except (UncertainPersistenceOutcomeError, DuplicateFinalizationError):
                # Never overwrite a possibly committed report as failed after RPC uncertainty
                logger.warning(
                    "Scan job %s ended with uncertain or duplicate persistence outcome; skipping failure override.",
                    job.scan_id,
                )
            except Exception as exc:
                logger.warning(
                    "Scan job %s terminated with error: %s",
                    job.scan_id,
                    redact_sensitive_text(str(exc)),
                )
                await self._safe_mark_interrupted(
                    job,
                    f"Scan failed: {redact_sensitive_text(str(exc))}",
                )
            finally:
                await self._release_scan_tracking(job.owner_user_id, job.scan_id)
                self._queue.task_done()

    async def _safe_mark_interrupted(self, job: _QueuedScanJob, message: str) -> None:
        """Conditionally mark a non-terminal scan failed without touching already-finalized scans."""
        try:
            current = await job.persistence.get_scan_for_owner(job.scan_id, job.owner_user_id)
            if current is None or current.status in _TERMINAL_STATUSES:
                return
            await job.persistence.mark_scan_failed(
                scan_id=job.scan_id,
                owner_user_id=job.owner_user_id,
                message=message,
                scoring_version=self._settings.scoring_version,
            )
        except Exception as exc:
            logger.warning(
                "Safe interrupted-state marking skipped for %s: %s",
                job.scan_id,
                redact_sensitive_text(str(exc)),
            )

    async def recover_stale_scans(
        self,
        persistence: ReportPersistenceService,
        *,
        limit: int = 25,
    ) -> int:
        """Conservatively recover stale non-terminal owned scans exceeding stale_scan_timeout_seconds.

        Limitations:
        - Intended only when single-instance deployment guarantees no other worker process owns these jobs.
        - Requires age > `stale_scan_timeout_seconds` rather than marking newly created jobs on timestamp alone.
        """
        cutoff = datetime.now(timezone.utc) - timedelta(
            seconds=self._settings.stale_scan_timeout_seconds
        )
        cutoff_iso = cutoff.isoformat()
        safe_limit = max(1, min(limit, 100))

        def _fetch_candidates() -> list[dict[str, Any]]:
            return execute_db_query(
                "list_stale_scans_for_recovery",
                lambda: (
                    persistence.scans_repo._client.table("scans")
                    .select("*")
                    .in_("status", list(_NON_TERMINAL_STATUS_VALUES))
                    .not_.is_("owner_user_id", "null")
                    .lt("created_at", cutoff_iso)
                    .order("created_at", desc=False)
                    .limit(safe_limit)
                    .execute()
                ),
            )

        rows = await run_db_operation(_fetch_candidates)
        recovered_count = 0

        for row in rows:
            try:
                record = ScanRecord.model_validate(row)
            except Exception:
                continue

            if record.owner_user_id is None:
                continue

            async with self._lock:
                if record.id in self._active_scan_ids or record.id in self._running_tasks:
                    continue

            latest = await persistence.get_scan_for_owner(record.id, record.owner_user_id)
            if latest is None or latest.status in _TERMINAL_STATUSES:
                continue

            try:
                await persistence.mark_scan_failed(
                    scan_id=latest.id,
                    owner_user_id=record.owner_user_id,
                    message=(
                        "Scan exceeded maximum stale recovery timeout without completion "
                        "(recovered after backend interruption)."
                    ),
                    scoring_version=self._settings.scoring_version,
                )
                recovered_count += 1
            except DuplicateFinalizationError:
                continue
            except Exception as exc:
                logger.warning(
                    "Stale scan recovery skipped for %s: %s",
                    latest.id,
                    redact_sensitive_text(str(exc)),
                )

        return recovered_count
