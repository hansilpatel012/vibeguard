"""Bounded ephemeral POST /playground static snippet analysis service (zero persistence)."""

import asyncio
from pathlib import Path
import shutil
import tempfile
import time

import httpx

from app.ai.orchestrator import AIEnrichmentOrchestrator
from app.ai.provider import LLMProvider
from app.core.config import Settings
from app.core.exceptions import QueueCapacityError, VibeGuardError
from app.ingestion.file_discovery import discover_repository_files
from app.ingestion.manifest import build_repository_manifest
from app.ingestion.service import IngestionSession
from app.ingestion.zip_extractor import ExtractionStats
from app.schemas.common import ScannerModuleStatus
from app.schemas.finding import FindingResponse
from app.schemas.playground import (
    PlaygroundScanRequest,
    PlaygroundScanResponse,
)
from app.schemas.repository import GitHubRepoMetadata
from app.schemas.scan import ScannerCoverage, ScoreBreakdownItem
from app.schemas.scanner import ScannerId
from app.schemas.scoring import RiskLevel, ScoreAvailability
from app.scanners.code_patterns import CodePatternScanner
from app.scanners.hidden_threats import HiddenThreatScanner
from app.scanners.orchestrator import ScannerOrchestrator
from app.scanners.registry import ScannerRegistry
from app.scanners.secrets import SecretScanner
from app.scoring import TrustScoringEngine, build_scoring_policy_from_settings


class PlaygroundService:
    """Runs local static scanners and optional consented AI enrichment on bounded ephemeral snippets."""

    def __init__(
        self,
        settings: Settings,
        *,
        registry: ScannerRegistry | None = None,
        llm_provider: LLMProvider | None = None,
        ai_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._custom_registry = registry
        self._llm_provider = llm_provider
        self._ai_transport = ai_transport
        self._concurrency_semaphore = asyncio.Semaphore(
            settings.playground_max_concurrent_requests
        )

    def _build_static_registry(self) -> ScannerRegistry:
        if self._custom_registry is not None:
            return self._custom_registry
        registry = ScannerRegistry(allow_mocks=False)
        registry.register(SecretScanner(self._settings))
        registry.register(CodePatternScanner(self._settings))
        registry.register(HiddenThreatScanner(self._settings))
        return registry

    async def analyze_snippet(self, request: PlaygroundScanRequest) -> PlaygroundScanResponse:
        """Analyze a snippet in an isolated temporary workspace and clean up before AI enrichment."""
        code_bytes = request.code.encode("utf-8")
        if len(code_bytes) > self._settings.playground_max_code_bytes:
            raise VibeGuardError(
                f"Submitted snippet exceeds maximum size ({self._settings.playground_max_code_bytes} bytes).",
                error_code="PLAYGROUND_CODE_TOO_LARGE",
                status_code=422,
            )

        try:
            await asyncio.wait_for(self._concurrency_semaphore.acquire(), timeout=2.0)
        except TimeoutError as exc:
            raise QueueCapacityError(
                "Playground concurrency capacity reached. Please retry shortly.",
                error_code="PLAYGROUND_CAPACITY_EXCEEDED",
                retry_after_seconds=5,
            ) from exc

        try:
            return await asyncio.wait_for(
                self._run_ephemeral_analysis(request, code_bytes),
                timeout=float(self._settings.playground_execution_timeout_seconds),
            )
        except TimeoutError as exc:
            raise VibeGuardError(
                "Playground static analysis exceeded execution timeout.",
                error_code="PLAYGROUND_TIMEOUT",
                status_code=504,
            ) from exc
        finally:
            self._concurrency_semaphore.release()

    async def _run_ephemeral_analysis(
        self,
        request: PlaygroundScanRequest,
        code_bytes: bytes,
    ) -> PlaygroundScanResponse:
        assert request.filename is not None
        started = time.monotonic()
        tmp_dir = Path(tempfile.mkdtemp(prefix="vibeguard_pg_"))

        try:
            target = (tmp_dir / request.filename).resolve()
            if target.parent != tmp_dir.resolve():
                raise VibeGuardError(
                    "Invalid playground target filename.",
                    error_code="INVALID_PLAYGROUND_FILENAME",
                    status_code=422,
                )
            target.write_bytes(code_bytes)

            discovery = discover_repository_files(
                tmp_dir,
                max_scanned_file_bytes=self._settings.playground_max_code_bytes,
            )
            metadata = GitHubRepoMetadata(
                owner="playground",
                repo="ephemeral-snippet",
                full_name="playground/ephemeral-snippet",
                description="Ephemeral snippet analysis",
                default_branch="snippet",
                size_kb=max(1, (len(code_bytes) + 1023) // 1024),
                language=request.language.value,
                is_private=False,
                commit_sha="0" * 40,
            )
            manifest = build_repository_manifest(
                metadata=metadata,
                downloaded_bytes=len(code_bytes),
                extraction_stats=ExtractionStats(
                    extracted_bytes=len(code_bytes),
                    total_entries=1,
                    extracted_files=1,
                ),
                discovery=discovery,
                ingestion_duration_seconds=max(0.0, time.monotonic() - started),
            )
            session = IngestionSession(
                manifest=manifest,
                workspace_root=tmp_dir,
                max_file_bytes=self._settings.playground_max_code_bytes,
                is_synthetic=False,
            )

            registry = self._build_static_registry()
            orchestrator = ScannerOrchestrator(self._settings, registry=registry)
            orchestration_result = await orchestrator.orchestrate(
                session,
                execution_provenance="production",
            )
        finally:
            if tmp_dir.exists():
                shutil.rmtree(tmp_dir, ignore_errors=True)

        # Temp directory is destroyed before deterministic scoring and AI enrichment run.
        scoring_engine = TrustScoringEngine(build_scoring_policy_from_settings(self._settings))
        scoring_result = scoring_engine.score(orchestration_result)

        ai_orchestrator = AIEnrichmentOrchestrator(
            self._settings,
            provider=self._llm_provider,
            transport=self._ai_transport,
        )
        ai_result = await ai_orchestrator.enrich_findings(
            orchestration_result.aggregation.findings,
            allow_external_enrichment=request.allow_external_enrichment,
            execution_provenance="production",
        )

        # Build ScannerCoverage preserving package_scanner as explicitly SKIPPED (not run on snippets)
        status_by_id = {
            item.scanner_id: item.status
            for item in scoring_result.scanner_coverage.scanner_results
        }
        package_status = status_by_id.get(
            ScannerId.PACKAGE_SCANNER.value, ScannerModuleStatus.SKIPPED
        )
        if not registry.is_available(ScannerId.PACKAGE_SCANNER):
            package_status = ScannerModuleStatus.SKIPPED

        scanner_coverage = ScannerCoverage(
            package_scanner=package_status,
            secret_scanner=status_by_id.get(
                ScannerId.SECRET_SCANNER.value, ScannerModuleStatus.UNAVAILABLE
            ),
            code_pattern_scanner=status_by_id.get(
                ScannerId.CODE_PATTERN_SCANNER.value, ScannerModuleStatus.UNAVAILABLE
            ),
            hidden_threat_scanner=status_by_id.get(
                ScannerId.HIDDEN_THREAT_SCANNER.value, ScannerModuleStatus.UNAVAILABLE
            ),
            is_complete=False,
        )

        findings = [
            FindingResponse(
                type=item.finding_type,
                severity=item.severity,
                file=item.file,
                line=item.line,
                title=item.title,
                redacted_evidence=item.redacted_evidence,
                explanation=item.explanation,
                potential_impact=item.potential_impact,
                recommended_fix=item.recommended_fix,
                verification_steps=item.verification_steps,
                confidence_note=item.confidence_note,
                fix_prompt=item.fix_prompt,
                enrichment_source=item.enrichment_source,
                enrichment_status=item.enrichment_status,
            )
            for item in ai_result.enrichments
        ]

        score_breakdown = [
            ScoreBreakdownItem(
                category=item.category.value,
                penalty=item.effective_penalty,
                raw_penalty=item.raw_penalty,
                penalty_cap=item.penalty_cap,
                cap_applied=item.cap_applied,
                finding_count=item.finding_count,
            )
            for item in scoring_result.category_breakdowns
        ]

        # Playground never issues an official repository trust_score
        availability = scoring_result.score_availability
        if availability == ScoreAvailability.COMPLETE:
            availability = ScoreAvailability.PROVISIONAL

        if availability == ScoreAvailability.UNAVAILABLE:
            provisional_score = None
            risk_level = RiskLevel.UNAVAILABLE
        else:
            provisional_score = (
                scoring_result.provisional_score
                if scoring_result.provisional_score is not None
                else scoring_result.trust_score
            )
            risk_level = scoring_result.risk_level

        warnings = list(dict.fromkeys([*scoring_result.warnings, *ai_result.warnings]))
        disclaimers = [
            "Snippet-only static analysis is provisional and does not represent full repository security.",
            "Dependency supply-chain and OSV vulnerability checks (package_scanner) are skipped on snippets.",
            "Playground snippets, findings, and scores are ephemeral and never saved to scan history.",
        ]

        return PlaygroundScanResponse(
            language=request.language,
            filename=request.filename,
            applicable_scanners=[
                ScannerId.SECRET_SCANNER.value,
                ScannerId.CODE_PATTERN_SCANNER.value,
                ScannerId.HIDDEN_THREAT_SCANNER.value,
            ],
            unavailable_scanners=[ScannerId.PACKAGE_SCANNER.value],
            trust_score=None,
            provisional_score=provisional_score,
            score_availability=availability,
            risk_level=risk_level,
            scoring_version=scoring_result.scoring_version,
            policy_fingerprint=scoring_result.policy_fingerprint,
            total_findings=scoring_result.total_findings,
            severity_summary=scoring_result.severity_summary,
            score_breakdown=score_breakdown,
            findings=findings,
            scanner_coverage=scanner_coverage,
            ai_coverage=ai_result.coverage,
            warnings=warnings,
            disclaimers=disclaimers,
        )
