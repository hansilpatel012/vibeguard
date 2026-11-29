"""Scanner orchestration engine with failure isolation, bounded concurrency, and cleanup safety."""

import asyncio
from collections.abc import Iterable
from datetime import datetime, timezone
import inspect
import logging
import threading
import time
from typing import Any
from uuid import UUID

from app.core.config import Settings, get_settings
from app.core.exceptions import VibeGuardError
from app.core.logging import redact_sensitive_text
from app.db.models import ScanLogCreateRecord, ScanUpdateRecord
from app.db.repositories.scan_logs import ScanLogsRepository
from app.db.repositories.scans import ScansRepository
from app.ingestion.service import IngestionSession
from app.schemas.common import ScanStatus, ScannerModuleStatus
from app.schemas.scanner import (
    OrchestrationResult,
    ScannerCoverageReport,
    ScannerExecutionLimits,
    ScannerExecutionResult,
)
from app.scanners.aggregator import FindingAggregator
from app.scanners.base import ScannerRunOutput, SyncScannerAdapter
from app.scanners.context import ScannerContext
from app.scanners.exceptions import OrchestrationDeadlineError, ScannerCancelledError, ScannerError
from app.scanners.registry import (
    EXPECTED_SCANNER_LABELS,
    RegisteredScanner,
    ScannerRegistry,
    create_default_production_registry,
)

logger = logging.getLogger(__name__)


class ScannerOrchestrator:
    """Executes registered scanners safely against an active Phase 3 IngestionSession."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        registry: ScannerRegistry | None = None,
        scans_repo: ScansRepository | None = None,
        scan_logs_repo: ScanLogsRepository | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._registry = (
            registry
            if registry is not None
            else create_default_production_registry(self._settings)
        )
        self._scans_repo = scans_repo
        self._scan_logs_repo = scan_logs_repo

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
                    stage="scanning",
                    status=status,
                    sanitized_message=redact_sensitive_text(message),
                )
            )
        except Exception as exc:
            logger.warning(
                "Failed to write scanning log for scan %s: %s",
                scan_id,
                redact_sensitive_text(str(exc)),
            )

    async def orchestrate(
        self,
        session: IngestionSession,
        *,
        scan_id: UUID | None = None,
        execution_provenance: str | None = None,
    ) -> OrchestrationResult:
        """Run enabled scanners with bounded concurrency and return sanitized findings + coverage."""
        if not session.workspace_root.is_dir():
            raise ScannerError("Ingestion workspace is not active.")

        started = time.monotonic()
        plan = self._registry.build_execution_plan()

        self._update_scan_status(scan_id, status=ScanStatus.SCANNING)
        self._write_scan_log(
            scan_id,
            status="started",
            message=(
                f"Starting scanner orchestration across {len(plan.enabled_scanners)} "
                f"enabled scanner(s)."
            ),
        )

        pipeline_cancel_event = threading.Event()
        semaphore = asyncio.Semaphore(self._settings.max_concurrent_scanners)
        active_futures: set[asyncio.Future[Any]] = set()
        scanner_cancel_events: list[threading.Event] = []

        async def _execute_one(
            entry: RegisteredScanner,
        ) -> tuple[ScannerExecutionResult, Iterable[Any] | None]:
            scanner_id = entry.metadata.scanner_id
            effective_timeout = min(
                entry.metadata.timeout_seconds,
                self._settings.scanner_timeout_seconds,
            )
            scanner_cancel = threading.Event()
            scanner_cancel_events.append(scanner_cancel)

            context = ScannerContext(
                session,
                limits=ScannerExecutionLimits(
                    timeout_seconds=effective_timeout,
                    max_findings=self._settings.max_findings_per_scanner,
                    max_file_size_bytes=session.max_file_bytes,
                ),
                scanner_cancel_event=scanner_cancel,
                pipeline_cancel_event=pipeline_cancel_event,
            )

            scanner_started = time.monotonic()
            async with semaphore:
                if pipeline_cancel_event.is_set():
                    raise asyncio.CancelledError

                try:
                    async with asyncio.timeout(effective_timeout):
                        if isinstance(entry.scanner, SyncScannerAdapter):
                            raw_output = await self._run_in_worker(
                                entry.scanner.scan_sync,
                                context,
                                active_futures=active_futures,
                            )
                        elif inspect.iscoroutinefunction(entry.scanner.scan):
                            raw_output = await entry.scanner.scan(context)
                        else:
                            raw_output = await self._run_in_worker(
                                entry.scanner.scan,
                                context,
                                active_futures=active_futures,
                            )
                except TimeoutError:
                    # Cancel ONLY this scanner independently; healthy scanners keep running.
                    scanner_cancel.set()
                    duration = round(max(0.0, time.monotonic() - scanner_started), 4)
                    return (
                        ScannerExecutionResult(
                            scanner_id=scanner_id,
                            scanner_name=entry.metadata.name,
                            scanner_version=entry.metadata.version,
                            status=ScannerModuleStatus.TIMED_OUT,
                            duration_seconds=duration,
                            is_mock=entry.metadata.is_mock,
                            error=(
                                f"Scanner '{scanner_id}' timed out after {effective_timeout}s."
                            ),
                        ),
                        None,
                    )
                except ScannerCancelledError:
                    if pipeline_cancel_event.is_set():
                        raise asyncio.CancelledError
                    duration = round(max(0.0, time.monotonic() - scanner_started), 4)
                    return (
                        ScannerExecutionResult(
                            scanner_id=scanner_id,
                            scanner_name=entry.metadata.name,
                            scanner_version=entry.metadata.version,
                            status=ScannerModuleStatus.FAILED,
                            duration_seconds=duration,
                            is_mock=entry.metadata.is_mock,
                            error=f"Scanner '{scanner_id}' was cancelled.",
                        ),
                        None,
                    )
                except asyncio.CancelledError:
                    scanner_cancel.set()
                    raise
                except VibeGuardError as exc:
                    duration = round(max(0.0, time.monotonic() - scanner_started), 4)
                    return (
                        ScannerExecutionResult(
                            scanner_id=scanner_id,
                            scanner_name=entry.metadata.name,
                            scanner_version=entry.metadata.version,
                            status=ScannerModuleStatus.FAILED,
                            duration_seconds=duration,
                            is_mock=entry.metadata.is_mock,
                            error=exc.message,
                        ),
                        None,
                    )
                except Exception as exc:
                    logger.warning(
                        "Scanner '%s' raised %s: %s",
                        scanner_id,
                        type(exc).__name__,
                        redact_sensitive_text(str(exc)),
                    )
                    duration = round(max(0.0, time.monotonic() - scanner_started), 4)
                    return (
                        ScannerExecutionResult(
                            scanner_id=scanner_id,
                            scanner_name=entry.metadata.name,
                            scanner_version=entry.metadata.version,
                            status=ScannerModuleStatus.FAILED,
                            duration_seconds=duration,
                            is_mock=entry.metadata.is_mock,
                            error=f"Scanner '{scanner_id}' failed ({type(exc).__name__}).",
                        ),
                        None,
                    )

            duration = round(max(0.0, time.monotonic() - scanner_started), 4)
            return (
                ScannerExecutionResult(
                    scanner_id=scanner_id,
                    scanner_name=entry.metadata.name,
                    scanner_version=entry.metadata.version,
                    status=ScannerModuleStatus.COMPLETED,
                    duration_seconds=duration,
                    is_mock=entry.metadata.is_mock,
                ),
                raw_output,
            )

        executed_pairs: list[tuple[RegisteredScanner, ScannerExecutionResult, Iterable[Any] | None]] = []

        try:
            async with asyncio.timeout(self._settings.scan_pipeline_deadline_seconds):
                raw_results = await asyncio.gather(
                    *(_execute_one(entry) for entry in plan.enabled_scanners)
                )
                for entry, (exec_res, raw_items) in zip(plan.enabled_scanners, raw_results, strict=True):
                    executed_pairs.append((entry, exec_res, raw_items))
        except TimeoutError as exc:
            pipeline_cancel_event.set()
            for evt in scanner_cancel_events:
                evt.set()
            err = OrchestrationDeadlineError(
                f"Scan orchestration exceeded {self._settings.scan_pipeline_deadline_seconds}s deadline."
            )
            await self._await_active_workers(active_futures)
            self._update_scan_status(
                scan_id,
                status=ScanStatus.FAILED,
                completed_at=datetime.now(timezone.utc),
            )
            self._write_scan_log(scan_id, status="failed", message=err.message)
            raise err from exc
        except asyncio.CancelledError:
            pipeline_cancel_event.set()
            for evt in scanner_cancel_events:
                evt.set()
            await self._await_active_workers(active_futures)
            self._update_scan_status(
                scan_id,
                status=ScanStatus.FAILED,
                completed_at=datetime.now(timezone.utc),
            )
            self._write_scan_log(
                scan_id,
                status="failed",
                message="Scanner orchestration was cancelled.",
            )
            raise
        except Exception as exc:
            pipeline_cancel_event.set()
            for evt in scanner_cancel_events:
                evt.set()
            await self._await_active_workers(active_futures)
            logger.exception(
                "Unexpected scanner orchestration failure: %s",
                redact_sensitive_text(str(exc)),
            )
            self._update_scan_status(
                scan_id,
                status=ScanStatus.FAILED,
                completed_at=datetime.now(timezone.utc),
            )
            self._write_scan_log(
                scan_id,
                status="failed",
                message="Scanner orchestration failed due to an unexpected internal error.",
            )
            raise ScannerError("Scanner orchestration failed unexpectedly.") from exc
        finally:
            # Ensure timed-out cooperative worker threads finish before returning
            # so caller's IngestionSession never deletes workspace under an active worker.
            await self._await_active_workers(active_futures)

        aggregator = FindingAggregator(
            eligible_paths=frozenset(item.relative_path for item in session.manifest.files),
            max_total_findings=self._settings.max_total_findings,
        )

        final_results_by_id: dict[str, ScannerExecutionResult] = {}

        for entry, exec_res, raw_output in executed_pairs:
            if exec_res.status == ScannerModuleStatus.COMPLETED and raw_output is not None:
                if isinstance(raw_output, ScannerRunOutput):
                    raw_items = raw_output.findings
                    extra_warnings = raw_output.warnings
                    incomplete_checks = max(0, raw_output.incomplete_checks)
                    usable_analysis = raw_output.usable_analysis
                    coverage_details = raw_output.coverage_details
                else:
                    raw_items = raw_output
                    extra_warnings = []
                    incomplete_checks = 0
                    usable_analysis = True
                    coverage_details = None

                outcome = aggregator.ingest_raw_findings(
                    scanner_id=entry.metadata.scanner_id,
                    supported_types=entry.metadata.supported_finding_types,
                    raw_items=raw_items,
                    max_per_scanner=self._settings.max_findings_per_scanner,
                )
                exec_res = exec_res.model_copy(
                    update={
                        "valid_finding_count": outcome.valid_count,
                        "rejected_finding_count": outcome.rejected_count,
                        "truncated": outcome.truncated,
                        "incomplete_checks": incomplete_checks,
                        "usable_analysis": usable_analysis,
                        "coverage_details": coverage_details,
                        "warnings": [*exec_res.warnings, *extra_warnings, *outcome.warnings],
                    }
                )
            elif exec_res.status != ScannerModuleStatus.COMPLETED:
                exec_res = exec_res.model_copy(update={"usable_analysis": False})
            final_results_by_id[entry.metadata.scanner_id] = exec_res

        for skipped_entry in plan.skipped_scanners:
            sid = skipped_entry.metadata.scanner_id
            final_results_by_id[sid] = ScannerExecutionResult(
                scanner_id=sid,
                scanner_name=skipped_entry.metadata.name,
                scanner_version=skipped_entry.metadata.version,
                status=ScannerModuleStatus.SKIPPED,
                usable_analysis=False,
                is_mock=skipped_entry.metadata.is_mock,
                warnings=[f"Scanner '{sid}' is disabled in registry."],
            )

        for missing_id in plan.unavailable_scanner_ids:
            final_results_by_id[missing_id] = ScannerExecutionResult(
                scanner_id=missing_id,
                scanner_name=EXPECTED_SCANNER_LABELS.get(missing_id, missing_id),
                scanner_version="unavailable",
                status=ScannerModuleStatus.UNAVAILABLE,
                usable_analysis=False,
                warnings=[f"Scanner '{missing_id}' is not registered or unavailable."],
            )

        ordered_ids: list[str] = list(self._registry.expected_scanner_ids)
        for sid in final_results_by_id:
            if sid not in ordered_ids:
                ordered_ids.append(sid)
        ordered_results = [final_results_by_id[sid] for sid in ordered_ids]

        aggregation = aggregator.build_summary()
        coverage = self._build_coverage_report(
            total_expected=plan.total_expected,
            results=ordered_results,
            total_rejected_findings=aggregation.total_rejected_findings,
            global_truncated_findings=aggregation.truncated_findings,
            aggregation_warnings=aggregation.warnings,
        )

        pipeline_duration = round(max(0.0, time.monotonic() - started), 4)
        all_warnings = list(dict.fromkeys([*coverage.warnings, *aggregation.warnings]))
        contains_mock = self._registry.allow_mocks or any(r.is_mock for r in ordered_results)
        uses_synthetic = getattr(session, "is_synthetic", False) or any(
            getattr(entry.scanner, "uses_mock_transport", False) for entry in plan.enabled_scanners
        )
        if contains_mock or execution_provenance == "test_mock":
            resolved_provenance = "test_mock"
        elif uses_synthetic or execution_provenance == "test_synthetic":
            resolved_provenance = "test_synthetic"
        else:
            resolved_provenance = "production"

        self._write_scan_log(
            scan_id,
            status="completed" if coverage.is_complete else "partial",
            message=(
                f"Scanning finished: {coverage.successful_scanners}/{coverage.total_expected_scanners} "
                f"expected scanners completed, {len(aggregation.findings)} unique findings, "
                f"coverage_complete={coverage.is_complete}."
            ),
        )

        return OrchestrationResult(
            scan_id=scan_id,
            coverage=coverage,
            aggregation=aggregation,
            should_mark_partial=not coverage.is_complete,
            contains_mock_results=contains_mock,
            execution_provenance=resolved_provenance,  # type: ignore[arg-type]
            pipeline_duration_seconds=pipeline_duration,
            warnings=all_warnings,
        )

    @staticmethod
    async def _run_in_worker(
        fn: Any,
        context: ScannerContext,
        *,
        active_futures: set[asyncio.Future[Any]],
    ) -> Any:
        loop = asyncio.get_running_loop()
        future = loop.run_in_executor(None, fn, context)
        active_futures.add(future)
        future.add_done_callback(active_futures.discard)
        return await asyncio.shield(future)

    @staticmethod
    async def _await_active_workers(active_futures: set[asyncio.Future[Any]]) -> None:
        if not active_futures:
            return
        await asyncio.gather(*list(active_futures), return_exceptions=True)

    @staticmethod
    def _build_coverage_report(
        *,
        total_expected: int,
        results: list[ScannerExecutionResult],
        total_rejected_findings: int,
        global_truncated_findings: int,
        aggregation_warnings: list[str],
    ) -> ScannerCoverageReport:
        successful = sum(
            1
            for r in results
            if r.status == ScannerModuleStatus.COMPLETED and r.usable_analysis
        )
        failed = sum(1 for r in results if r.status == ScannerModuleStatus.FAILED)
        timed_out = sum(1 for r in results if r.status == ScannerModuleStatus.TIMED_OUT)
        skipped = sum(1 for r in results if r.status == ScannerModuleStatus.SKIPPED)
        unavailable = sum(1 for r in results if r.status == ScannerModuleStatus.UNAVAILABLE)
        available = len(results) - unavailable
        any_truncated = global_truncated_findings > 0 or any(r.truncated for r in results)
        any_incomplete_checks = any(r.incomplete_checks > 0 for r in results)
        any_unusable_completed = any(
            r.status == ScannerModuleStatus.COMPLETED and not r.usable_analysis
            for r in results
        )

        warnings: list[str] = []
        for res in results:
            warnings.extend(res.warnings)
            if res.error:
                warnings.append(res.error)
        warnings.extend(aggregation_warnings)

        is_complete = (
            unavailable == 0
            and skipped == 0
            and failed == 0
            and timed_out == 0
            and total_rejected_findings == 0
            and not any_truncated
            and not any_incomplete_checks
            and not any_unusable_completed
            and successful >= total_expected
        )

        return ScannerCoverageReport(
            total_expected_scanners=total_expected,
            available_scanners=available,
            successful_scanners=successful,
            failed_scanners=failed,
            timed_out_scanners=timed_out,
            skipped_scanners=skipped,
            unavailable_scanners=unavailable,
            is_complete=is_complete,
            scanner_results=results,
            warnings=list(dict.fromkeys(warnings)),
        )
