"""Complete internal scan pipeline: Ingestion -> 4 Scanners -> Scoring -> AI Enrichment -> Cleanup."""

import logging
from pathlib import Path
import time
from uuid import UUID

import httpx

from app.ai.orchestrator import AIEnrichmentOrchestrator
from app.ai.provider import LLMProvider
from app.core.config import Settings, get_settings
from app.core.logging import redact_sensitive_text
from app.db.exceptions import DuplicateFinalizationError, UncertainPersistenceOutcomeError
from app.db.report_persistence import ReportPersistenceService
from app.db.repositories.scan_logs import ScanLogsRepository
from app.db.repositories.scans import ScansRepository
from app.ingestion.service import IngestionService
from app.schemas.ai import CompleteScanReport
from app.scanners.code_patterns import CodePatternScanner
from app.scanners.hidden_threats import HiddenThreatScanner
from app.scanners.orchestrator import ScannerOrchestrator
from app.scanners.package import PackageScanner
from app.scanners.registry import ScannerRegistry, create_default_production_registry
from app.scanners.secrets import SecretScanner
from app.scoring import TrustScoringEngine, build_scoring_policy_from_settings, record_scoring_lifecycle
from app.scoring.persistence import MockResultsPersistenceError

logger = logging.getLogger(__name__)


async def execute_internal_scan_pipeline(
    repo_url: str,
    *,
    settings: Settings | None = None,
    github_transport: httpx.AsyncBaseTransport | None = None,
    package_transport: httpx.AsyncBaseTransport | None = None,
    ai_transport: httpx.AsyncBaseTransport | None = None,
    llm_provider: LLMProvider | None = None,
    registry: ScannerRegistry | None = None,
    allow_external_enrichment: bool | None = None,
    scan_id: UUID | None = None,
    owner_user_id: UUID | None = None,
    scans_repo: ScansRepository | None = None,
    scan_logs_repo: ScanLogsRepository | None = None,
    report_persistence: ReportPersistenceService | None = None,
    total_budget_seconds: float | None = None,
) -> CompleteScanReport:
    """Execute the full VibeGuard static security pipeline in isolated memory/temp workspaces.

    Guarantees:
    - Temporary extracted repository directory is deleted immediately after scanning, BEFORE AI
      enrichment executes.
    - Deterministic TrustScoringEngine runs independently of LLM success/failure.
    - Synthetic/mocked executions preserve explicit provenance and never enter production persistence.
    """
    active_settings = settings or get_settings()

    if report_persistence is not None and (scan_id is None or owner_user_id is None):
        raise ValueError(
            "Both scan_id and owner_user_id are required when report_persistence is enabled."
        )

    if registry is not None:
        active_registry = registry
    elif package_transport is not None:
        active_registry = ScannerRegistry(allow_mocks=False)
        active_registry.register(PackageScanner(active_settings, transport=package_transport))
        active_registry.register(SecretScanner(active_settings))
        active_registry.register(CodePatternScanner(active_settings))
        active_registry.register(HiddenThreatScanner(active_settings))
    else:
        active_registry = create_default_production_registry(active_settings)

    active_scans_repo = scans_repo or (
        report_persistence.scans_repo if report_persistence is not None else None
    )
    active_logs_repo = scan_logs_repo or (
        report_persistence.scan_logs_repo if report_persistence is not None else None
    )

    ingestion = IngestionService(
        active_settings,
        scans_repo=active_scans_repo,
        scan_logs_repo=active_logs_repo,
        transport=github_transport,
    )
    scanner_orchestrator = ScannerOrchestrator(
        active_settings,
        registry=active_registry,
        scans_repo=active_scans_repo,
        scan_logs_repo=active_logs_repo,
    )
    policy = build_scoring_policy_from_settings(active_settings)
    scoring_engine = TrustScoringEngine(policy)
    ai_orchestrator = AIEnrichmentOrchestrator(
        active_settings,
        provider=llm_provider,
        scans_repo=active_scans_repo,
        scan_logs_repo=active_logs_repo,
        transport=ai_transport,
    )

    workspace_parent: Path | None = None
    manifest = None
    provenance_override: str | None = None
    if github_transport is not None or package_transport is not None:
        provenance_override = "test_synthetic"

    if report_persistence is not None and (
        provenance_override is not None or active_registry.allow_mocks
    ):
        raise MockResultsPersistenceError(
            "Synthetic or mocked scan executions cannot use production report persistence."
        )

    finalization_attempted = False
    pipeline_started = time.monotonic()

    try:
        async with ingestion.ingest_repository(repo_url, scan_id=scan_id) as session:
            workspace_parent = session.workspace_root.parent
            manifest = session.manifest
            orchestration_result = await scanner_orchestrator.orchestrate(
                session,
                scan_id=scan_id,
                execution_provenance=provenance_override,
            )

        # Workspace MUST already be cleaned before AI enrichment begins
        workspace_cleaned = workspace_parent is not None and (not workspace_parent.exists())

        scoring_result = scoring_engine.score(orchestration_result)

        # Only update non-destructive scoring stage log/status for genuine production runs
        if (
            scan_id is not None
            and scoring_result.execution_provenance == "production"
            and not scoring_result.contains_mock_results
        ):
            record_scoring_lifecycle(
                scan_id,
                scoring_result,
                scans_repo=active_scans_repo,
                scan_logs_repo=active_logs_repo,
            )

        if total_budget_seconds is not None:
            elapsed = time.monotonic() - pipeline_started
            remaining_budget = max(5, int(total_budget_seconds - elapsed))
            if remaining_budget < active_settings.ai_total_deadline_seconds:
                bounded_settings = active_settings.model_copy(
                    update={"ai_total_deadline_seconds": remaining_budget}
                )
                ai_orchestrator = AIEnrichmentOrchestrator(
                    bounded_settings,
                    provider=llm_provider,
                    scans_repo=active_scans_repo,
                    scan_logs_repo=active_logs_repo,
                    transport=ai_transport,
                )

        ai_result = await ai_orchestrator.enrich_findings(
            orchestration_result.aggregation.findings,
            allow_external_enrichment=allow_external_enrichment,
            execution_provenance=orchestration_result.execution_provenance,
            scan_id=scan_id,
        )

        assert manifest is not None
        all_warnings = list(dict.fromkeys([*scoring_result.warnings, *ai_result.warnings]))

        report = CompleteScanReport(
            metadata=manifest.metadata,
            commit_sha=manifest.commit_sha,
            scoring_result=scoring_result,
            ai_result=ai_result,
            execution_provenance=orchestration_result.execution_provenance,
            workspace_cleaned=workspace_cleaned,
            warnings=all_warnings,
        )

        if report_persistence is not None:
            assert scan_id is not None and owner_user_id is not None
            finalization_attempted = True
            await report_persistence.finalize_scan_report(
                scan_id=scan_id,
                owner_user_id=owner_user_id,
                report=report,
            )

        return report
    except Exception as exc:
        # Never mark a scan failed once atomic RPC finalization has been attempted or committed.
        if (
            report_persistence is not None
            and scan_id is not None
            and owner_user_id is not None
            and provenance_override is None
            and not finalization_attempted
            and not isinstance(exc, (UncertainPersistenceOutcomeError, DuplicateFinalizationError))
        ):
            try:
                await report_persistence.mark_scan_failed(
                    scan_id=scan_id,
                    owner_user_id=owner_user_id,
                    message=f"Scan pipeline interrupted: {redact_sensitive_text(str(exc))}",
                    scoring_version=policy.scoring_version,
                    policy_fingerprint=policy.policy_fingerprint,
                )
            except Exception as persist_exc:
                logger.warning(
                    "Failed persisting interrupted scan state for %s: %s",
                    scan_id,
                    redact_sensitive_text(str(persist_exc)),
                )
        raise
