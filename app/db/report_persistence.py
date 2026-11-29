"""Transactional report persistence service and pure RPC payload mappers for Phase 7B."""

from collections import Counter
import hashlib
import json
import logging
from typing import Any
from uuid import UUID

from supabase import Client

from app.core.logging import redact_sensitive_text
from app.db.client import execute_db_rpc, run_db_operation
from app.db.exceptions import (
    DatabaseTimeoutError,
    DatabaseUnavailableError,
    DuplicateFinalizationError,
    InvalidPersistencePayloadError,
    RecordNotFoundError,
    ScanOwnershipError,
    UncertainPersistenceOutcomeError,
)
from app.db.models import (
    FinalReportRpcPayload,
    PendingScanCreationResult,
    PersistedFinalizationResult,
    PersistedScanReport,
    RpcBreakdownItem,
    ScanLogCreateRecord,
    ScanRecord,
    ScanUpdateRecord,
    validate_relative_repo_path,
)
from app.db.repositories.findings import FindingsRepository
from app.db.repositories.scan_logs import ScanLogsRepository
from app.db.repositories.scans import ScansRepository
from app.db.repositories.score_breakdowns import ScoreBreakdownsRepository
from app.schemas.ai import AIEnrichmentCoverage, CompleteScanReport, FindingEnrichment
from app.schemas.common import FindingType, ScanStatus
from app.schemas.repository import validate_commit_sha
from app.schemas.scoring import RiskLevel, ScoreAvailability, ScoringPolicy
from app.scoring.persistence import MockResultsPersistenceError, ensure_production_provenance

logger = logging.getLogger(__name__)


def _sanitize_json_tree(value: Any) -> Any:
    """Recursively redact sensitive strings inside JSON-compatible payloads."""
    if isinstance(value, str):
        return redact_sensitive_text(value)
    if isinstance(value, list):
        return [_sanitize_json_tree(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _sanitize_json_tree(v) for k, v in value.items()}
    return value


def compute_canonical_report_digest(digest_input: dict[str, Any]) -> str:
    """Compute a deterministic 64-char SHA-256 hex digest over normalized persistence payloads."""
    canonical = json.dumps(digest_input, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def resolve_terminal_status_and_scores(
    score_availability: ScoreAvailability,
    *,
    trust_score: int | None,
    provisional_score: int | None,
    risk_level: RiskLevel,
) -> tuple[ScanStatus, int | None, int | None]:
    """Validate and resolve terminal scan status and score nullability invariants."""
    if score_availability == ScoreAvailability.COMPLETE:
        if trust_score is None or not (0 <= trust_score <= 100):
            raise InvalidPersistencePayloadError(
                "Complete score availability requires an official trust_score in 0..100."
            )
        if provisional_score is not None:
            raise InvalidPersistencePayloadError(
                "Complete score availability must leave provisional_score as None."
            )
        if risk_level == RiskLevel.UNAVAILABLE:
            raise InvalidPersistencePayloadError(
                "Complete score availability cannot classify risk_level as unavailable."
            )
        return ScanStatus.COMPLETED, trust_score, None

    if score_availability == ScoreAvailability.PROVISIONAL:
        if trust_score is not None:
            raise InvalidPersistencePayloadError(
                "Provisional score availability must keep official trust_score as None."
            )
        if provisional_score is None or not (0 <= provisional_score <= 100):
            raise InvalidPersistencePayloadError(
                "Provisional score availability requires provisional_score in 0..100."
            )
        if risk_level == RiskLevel.UNAVAILABLE:
            raise InvalidPersistencePayloadError(
                "Provisional score availability cannot classify risk_level as unavailable."
            )
        return ScanStatus.PARTIAL, None, provisional_score

    # ScoreAvailability.UNAVAILABLE
    if trust_score is not None or provisional_score is not None:
        raise InvalidPersistencePayloadError(
            "Unavailable analysis must keep both trust_score and provisional_score as None."
        )
    if risk_level != RiskLevel.UNAVAILABLE:
        raise InvalidPersistencePayloadError(
            "Unavailable analysis must classify risk_level as unavailable."
        )
    return ScanStatus.FAILED, None, None


def map_enrichment_to_rpc_finding(enrichment: FindingEnrichment) -> dict[str, Any]:
    """Map an enriched finding into a validated, sanitized JSON dict for RPC insertion."""
    relative_path = validate_relative_repo_path(enrichment.file)
    return {
        "type": enrichment.finding_type.value,
        "severity": enrichment.severity.value,
        "file": relative_path,
        "line": int(enrichment.line),
        "title": redact_sensitive_text(enrichment.title),
        "redacted_evidence": redact_sensitive_text(enrichment.redacted_evidence),
        "explanation": redact_sensitive_text(enrichment.explanation),
        "potential_impact": redact_sensitive_text(enrichment.potential_impact),
        "recommended_fix": redact_sensitive_text(enrichment.recommended_fix),
        "verification_steps": [
            redact_sensitive_text(step) for step in enrichment.verification_steps if step and step.strip()
        ],
        "confidence_note": redact_sensitive_text(enrichment.confidence_note),
        "fix_prompt": redact_sensitive_text(enrichment.fix_prompt),
        "enrichment_source": enrichment.enrichment_source.value,
        "enrichment_status": enrichment.enrichment_status.value,
    }


def _validate_and_build_breakdowns(
    report: CompleteScanReport,
    *,
    expected_policy: ScoringPolicy | None,
) -> list[dict[str, Any]]:
    """Validate category breakdowns against findings, scoring arithmetic, and policy."""
    scoring = report.scoring_result
    if expected_policy is not None and scoring.policy_fingerprint != expected_policy.policy_fingerprint:
        raise InvalidPersistencePayloadError(
            "Scoring policy fingerprint mismatch against backend scoring policy."
        )

    finding_type_counts = Counter(item.finding_type for item in report.ai_result.enrichments)
    seen_categories: set[FindingType] = set()
    rpc_breakdowns: list[dict[str, Any]] = []
    effective_total = 0

    for item in scoring.category_breakdowns:
        if item.category in seen_categories:
            raise InvalidPersistencePayloadError(
                f"Duplicate category '{item.category.value}' in score breakdowns."
            )
        seen_categories.add(item.category)

        actual_cat_count = finding_type_counts.get(item.category, 0)
        if item.finding_count != actual_cat_count:
            raise InvalidPersistencePayloadError(
                f"Breakdown finding_count mismatch for '{item.category.value}'."
            )

        if expected_policy is not None:
            expected_cap = expected_policy.category_caps.cap_for(item.category)
            if item.penalty_cap != expected_cap:
                raise InvalidPersistencePayloadError(
                    f"Category penalty_cap mismatch for '{item.category.value}'."
                )

        validated = RpcBreakdownItem(
            category=item.category,
            finding_count=item.finding_count,
            raw_penalty=item.raw_penalty,
            penalty_cap=item.penalty_cap,
            effective_penalty=item.effective_penalty,
            cap_applied=item.cap_applied,
        )
        effective_total += validated.effective_penalty
        rpc_breakdowns.append(validated.model_dump(mode="json"))

    if sum(item.finding_count for item in scoring.category_breakdowns) != scoring.total_findings:
        raise InvalidPersistencePayloadError(
            "Sum of category breakdown finding counts does not match total_findings."
        )

    if scoring.score_availability in {ScoreAvailability.COMPLETE, ScoreAvailability.PROVISIONAL}:
        if len(seen_categories) != len(FindingType):
            raise InvalidPersistencePayloadError(
                "Scored reports must include all 7 canonical category breakdowns."
            )
        expected_score = max(0, min(100, 100 - effective_total))
        actual_score = (
            scoring.trust_score
            if scoring.score_availability == ScoreAvailability.COMPLETE
            else scoring.provisional_score
        )
        if actual_score != expected_score:
            raise InvalidPersistencePayloadError(
                "Declared trust/provisional score does not match breakdown penalty calculation."
            )

    return rpc_breakdowns


def build_final_report_rpc_params(
    *,
    scan_id: UUID,
    owner_user_id: UUID,
    report: CompleteScanReport,
    policy: ScoringPolicy | None = None,
    log_message: str | None = None,
) -> FinalReportRpcPayload:
    """Validate a CompleteScanReport and map it into an atomic persist_final_scan_report RPC payload."""
    # Never rely on scanner is_mock alone: enforce explicit provenance plus scanner_coverage flags.
    if report.execution_provenance != "production":
        raise MockResultsPersistenceError()
    ensure_production_provenance(report.scoring_result)
    if any(scanner.is_mock for scanner in report.scoring_result.scanner_coverage.scanner_results):
        raise MockResultsPersistenceError(
            "Scanner coverage includes mock scanner output and cannot enter production persistence."
        )

    scoring = report.scoring_result
    if len(report.ai_result.enrichments) != scoring.total_findings:
        raise InvalidPersistencePayloadError(
            "Enriched findings count must equal scoring_result.total_findings."
        )

    commit_sha = validate_commit_sha(report.commit_sha)
    final_status, official_score, provisional_score = resolve_terminal_status_and_scores(
        scoring.score_availability,
        trust_score=scoring.trust_score,
        provisional_score=scoring.provisional_score,
        risk_level=scoring.risk_level,
    )

    findings_payload = [map_enrichment_to_rpc_finding(item) for item in report.ai_result.enrichments]
    breakdowns_payload = _validate_and_build_breakdowns(report, expected_policy=policy)

    repo_metadata = _sanitize_json_tree(report.metadata.model_dump(mode="json"))
    scanner_coverage = _sanitize_json_tree(scoring.scanner_coverage.model_dump(mode="json"))
    ai_coverage = _sanitize_json_tree(report.ai_result.coverage.model_dump(mode="json"))
    warnings_list = list(
        dict.fromkeys(
            redact_sensitive_text(item)
            for item in [*scoring.warnings, *report.ai_result.warnings, *report.warnings]
            if item and item.strip()
        )
    )

    default_log = (
        f"Persisted final {final_status.value} report "
        f"(availability={scoring.score_availability.value}, "
        f"trust_score={official_score}, provisional_score={provisional_score}, "
        f"findings={scoring.total_findings}, provenance=production)."
    )
    sanitized_log = redact_sensitive_text((log_message or default_log).strip())

    digest_input = {
        "scan_id": str(scan_id),
        "owner_user_id": str(owner_user_id),
        "execution_provenance": "production",
        "final_status": final_status.value,
        "repo_full_name": report.metadata.full_name,
        "default_branch": report.metadata.default_branch,
        "commit_sha": commit_sha,
        "repository_metadata": repo_metadata,
        "trust_score": official_score,
        "provisional_score": provisional_score,
        "score_availability": scoring.score_availability.value,
        "risk_level": scoring.risk_level.value,
        "scoring_version": scoring.scoring_version,
        "policy_fingerprint": scoring.policy_fingerprint,
        "total_findings": scoring.total_findings,
        "scanner_coverage": scanner_coverage,
        "ai_coverage": ai_coverage,
        "warnings": warnings_list,
        "findings": findings_payload,
        "score_breakdowns": breakdowns_payload,
    }
    report_digest = compute_canonical_report_digest(digest_input)

    return FinalReportRpcPayload(
        p_scan_id=str(scan_id),
        p_expected_owner_user_id=str(owner_user_id),
        p_execution_provenance="production",
        p_report_digest=report_digest,
        p_final_status=final_status.value,  # type: ignore[arg-type]
        p_repo_full_name=redact_sensitive_text(report.metadata.full_name),
        p_default_branch=redact_sensitive_text(report.metadata.default_branch),
        p_commit_sha=commit_sha,
        p_repository_metadata=repo_metadata,
        p_trust_score=official_score,
        p_provisional_score=provisional_score,
        p_score_availability=scoring.score_availability.value,  # type: ignore[arg-type]
        p_risk_level=scoring.risk_level.value,
        p_scoring_version=scoring.scoring_version,
        p_policy_fingerprint=scoring.policy_fingerprint,
        p_total_findings=scoring.total_findings,
        p_scanner_coverage=scanner_coverage,
        p_ai_coverage=ai_coverage,
        p_warnings=warnings_list,
        p_findings=findings_payload,
        p_score_breakdowns=breakdowns_payload,
        p_log_message=sanitized_log,
    )


def build_failed_scan_rpc_params(
    *,
    scan_id: UUID,
    owner_user_id: UUID,
    message: str,
    scoring_version: str | None = None,
    policy_fingerprint: str | None = None,
    commit_sha: str | None = None,
    repo_full_name: str | None = None,
    default_branch: str | None = None,
    repository_metadata: dict[str, Any] | None = None,
    scanner_coverage: dict[str, Any] | None = None,
    ai_coverage: dict[str, Any] | None = None,
    warnings: list[str] | None = None,
) -> FinalReportRpcPayload:
    """Build atomic terminal failure RPC payload for interrupted or unavailable scans."""
    normalized_sha = validate_commit_sha(commit_sha) if commit_sha else None
    clean_metadata = _sanitize_json_tree(repository_metadata) if repository_metadata else None
    clean_scanner_cov = _sanitize_json_tree(scanner_coverage) if scanner_coverage else None
    clean_ai_cov = _sanitize_json_tree(ai_coverage) if ai_coverage else None
    clean_warnings = [
        redact_sensitive_text(item) for item in (warnings or []) if item and item.strip()
    ]
    sanitized_msg = redact_sensitive_text(message.strip()) or "Scan failed prior to completion."

    digest_input = {
        "scan_id": str(scan_id),
        "owner_user_id": str(owner_user_id),
        "execution_provenance": "production",
        "final_status": "failed",
        "repo_full_name": repo_full_name,
        "default_branch": default_branch,
        "commit_sha": normalized_sha,
        "repository_metadata": clean_metadata,
        "trust_score": None,
        "provisional_score": None,
        "score_availability": "unavailable",
        "risk_level": "unavailable",
        "scoring_version": scoring_version,
        "policy_fingerprint": policy_fingerprint,
        "total_findings": 0,
        "scanner_coverage": clean_scanner_cov,
        "ai_coverage": clean_ai_cov,
        "warnings": clean_warnings,
        "findings": [],
        "score_breakdowns": [],
    }
    report_digest = compute_canonical_report_digest(digest_input)

    return FinalReportRpcPayload(
        p_scan_id=str(scan_id),
        p_expected_owner_user_id=str(owner_user_id),
        p_execution_provenance="production",
        p_report_digest=report_digest,
        p_final_status="failed",
        p_repo_full_name=redact_sensitive_text(repo_full_name) if repo_full_name else None,
        p_default_branch=redact_sensitive_text(default_branch) if default_branch else None,
        p_commit_sha=normalized_sha,
        p_repository_metadata=clean_metadata,
        p_trust_score=None,
        p_provisional_score=None,
        p_score_availability="unavailable",
        p_risk_level="unavailable",
        p_scoring_version=scoring_version,
        p_policy_fingerprint=policy_fingerprint,
        p_total_findings=0,
        p_scanner_coverage=clean_scanner_cov,
        p_ai_coverage=clean_ai_cov,
        p_warnings=clean_warnings,
        p_findings=[],
        p_score_breakdowns=[],
        p_log_message=sanitized_msg,
    )


class ReportPersistenceService:
    """Non-blocking transactional Supabase persistence layer for scan lifecycles and final reports."""

    def __init__(
        self,
        client: Client,
        *,
        policy: ScoringPolicy | None = None,
    ) -> None:
        self._client = client
        self._policy = policy
        self.scans_repo = ScansRepository(client)
        self.findings_repo = FindingsRepository(client)
        self.score_breakdowns_repo = ScoreBreakdownsRepository(client)
        self.scan_logs_repo = ScanLogsRepository(client)

    async def create_pending_scan(
        self,
        *,
        owner_user_id: UUID,
        repo_url: str,
        idempotency_key: str | None = None,
        scoring_version: str | None = None,
        repo_full_name: str | None = None,
        default_branch: str | None = None,
    ) -> PendingScanCreationResult:
        """Create an owner-scoped pending scan record cleanly off the asyncio event loop."""
        return await run_db_operation(
            lambda: self.scans_repo.create_pending_for_owner(
                owner_user_id=owner_user_id,
                repo_url=repo_url,
                idempotency_key=idempotency_key,
                scoring_version=scoring_version,
                repo_full_name=repo_full_name,
                default_branch=default_branch,
            )
        )

    async def get_scan_for_owner(
        self, scan_id: UUID, owner_user_id: UUID
    ) -> ScanRecord | None:
        """Retrieve a scan only if owned by owner_user_id (legacy ownerless records remain hidden)."""
        return await run_db_operation(
            lambda: self.scans_repo.get_by_id_for_owner(scan_id, owner_user_id)
        )

    async def list_scans_for_owner(
        self, owner_user_id: UUID, *, limit: int = 20, offset: int = 0
    ) -> list[ScanRecord]:
        """List paginated history strictly owned by owner_user_id."""
        return await run_db_operation(
            lambda: self.scans_repo.list_by_owner(owner_user_id, limit=limit, offset=offset)
        )

    async def update_lifecycle_state(
        self,
        *,
        scan_id: UUID,
        owner_user_id: UUID,
        status: ScanStatus,
        stage: str,
        message: str,
        warnings: list[str] | None = None,
    ) -> ScanRecord:
        """Safely advance non-terminal scan status and record a sanitized scan_logs entry."""
        clean_warnings = (
            [redact_sensitive_text(item) for item in warnings if item and item.strip()]
            if warnings is not None
            else None
        )
        scan_update = ScanUpdateRecord(status=status, warnings=clean_warnings)
        log_record = ScanLogCreateRecord(
            scan_id=scan_id,
            stage=stage,
            status=status.value,
            sanitized_message=redact_sensitive_text(message),
        )

        def _apply() -> ScanRecord:
            updated = self.scans_repo.update_lifecycle_for_owner(
                scan_id, owner_user_id, scan_update
            )
            self.scan_logs_repo.create(log_record)
            return updated

        return await run_db_operation(_apply)

    def _invoke_final_rpc_sync(self, rpc_payload: FinalReportRpcPayload) -> PersistedFinalizationResult:
        """Invoke public.persist_final_scan_report synchronously (called inside worker thread)."""
        payload_dict = rpc_payload.model_dump(mode="json")
        # Never log full RPC payload (contains findings / repository metadata)
        logger.info(
            "Executing atomic persist_final_scan_report RPC (scan_id=%s, status=%s, findings=%d).",
            rpc_payload.p_scan_id,
            rpc_payload.p_final_status,
            rpc_payload.p_total_findings,
        )
        rows = execute_db_rpc(
            "persist_final_scan_report",
            lambda: self._client.rpc("persist_final_scan_report", payload_dict).execute(),
        )
        if not rows:
            raise DatabaseUnavailableError(
                "Atomic report finalization RPC returned no confirmation row."
            )
        row = rows[0]
        return PersistedFinalizationResult(
            scan_id=UUID(str(row["scan_id"])),
            status=ScanStatus(str(row["status"])),
            persisted_findings=int(row["persisted_findings"]),
            persisted_breakdowns=int(row["persisted_breakdowns"]),
            idempotent_replay=bool(row.get("idempotent_replay", False)),
            recovered_after_uncertainty=False,
            report_digest=rpc_payload.p_report_digest,
        )

    def _recover_uncertain_rpc_sync(
        self,
        scan_id: UUID,
        owner_user_id: UUID,
        rpc_payload: FinalReportRpcPayload,
    ) -> PersistedFinalizationResult:
        """Resolve an interrupted/timed-out RPC outcome safely without duplicating or fabricating."""
        try:
            existing = self.scans_repo.get_by_id_for_owner(scan_id, owner_user_id)
        except Exception as exc:
            logger.warning(
                "Unable to verify scan %s after uncertain RPC outcome: %s",
                scan_id,
                redact_sensitive_text(str(exc)),
            )
            raise UncertainPersistenceOutcomeError() from exc

        if existing is None:
            raw = self.scans_repo.get_by_id(scan_id)
            if raw is not None:
                raise ScanOwnershipError()
            raise RecordNotFoundError(f"Scan {scan_id} was not found during recovery.")

        if existing.status in {ScanStatus.COMPLETED, ScanStatus.PARTIAL, ScanStatus.FAILED}:
            if (
                existing.report_digest == rpc_payload.p_report_digest
                and existing.status.value == rpc_payload.p_final_status
            ):
                persisted_findings = self.findings_repo.list_by_scan(scan_id)
                persisted_breakdowns = self.score_breakdowns_repo.list_by_scan(scan_id)
                if len(persisted_findings) != rpc_payload.p_total_findings or len(
                    persisted_breakdowns
                ) != len(rpc_payload.p_score_breakdowns):
                    raise UncertainPersistenceOutcomeError(
                        "Finalized scan digest matched after recovery, but finding/breakdown counts diverged."
                    )
                return PersistedFinalizationResult(
                    scan_id=scan_id,
                    status=existing.status,
                    persisted_findings=len(persisted_findings),
                    persisted_breakdowns=len(persisted_breakdowns),
                    idempotent_replay=True,
                    recovered_after_uncertainty=True,
                    report_digest=rpc_payload.p_report_digest,
                )
            raise DuplicateFinalizationError(
                f"Scan {scan_id} was already finalized with a different report."
            )

        # Prior attempt rolled back or never executed: attempt one bounded idempotent retry
        try:
            retry_result = self._invoke_final_rpc_sync(rpc_payload)
        except (DatabaseTimeoutError, DatabaseUnavailableError) as exc:
            raise UncertainPersistenceOutcomeError() from exc

        return PersistedFinalizationResult(
            scan_id=retry_result.scan_id,
            status=retry_result.status,
            persisted_findings=retry_result.persisted_findings,
            persisted_breakdowns=retry_result.persisted_breakdowns,
            idempotent_replay=retry_result.idempotent_replay,
            recovered_after_uncertainty=True,
            report_digest=retry_result.report_digest,
        )

    async def _execute_atomic_rpc(
        self,
        scan_id: UUID,
        owner_user_id: UUID,
        rpc_payload: FinalReportRpcPayload,
    ) -> PersistedFinalizationResult:
        try:
            return await run_db_operation(lambda: self._invoke_final_rpc_sync(rpc_payload))
        except (DatabaseTimeoutError, DatabaseUnavailableError):
            return await run_db_operation(
                lambda: self._recover_uncertain_rpc_sync(scan_id, owner_user_id, rpc_payload)
            )

    async def finalize_scan_report(
        self,
        *,
        scan_id: UUID,
        owner_user_id: UUID,
        report: CompleteScanReport,
        log_message: str | None = None,
    ) -> PersistedFinalizationResult:
        """Atomically persist a validated production CompleteScanReport via PostgreSQL RPC."""
        rpc_payload = build_final_report_rpc_params(
            scan_id=scan_id,
            owner_user_id=owner_user_id,
            report=report,
            policy=self._policy,
            log_message=log_message,
        )
        return await self._execute_atomic_rpc(scan_id, owner_user_id, rpc_payload)

    async def mark_scan_failed(
        self,
        *,
        scan_id: UUID,
        owner_user_id: UUID,
        message: str,
        scoring_version: str | None = None,
        policy_fingerprint: str | None = None,
        commit_sha: str | None = None,
        repo_full_name: str | None = None,
        default_branch: str | None = None,
        repository_metadata: dict[str, Any] | None = None,
        scanner_coverage: dict[str, Any] | None = None,
        ai_coverage: dict[str, Any] | None = None,
        warnings: list[str] | None = None,
    ) -> PersistedFinalizationResult:
        """Atomically persist terminal 'failed' status for an interrupted or unavailable scan."""
        rpc_payload = build_failed_scan_rpc_params(
            scan_id=scan_id,
            owner_user_id=owner_user_id,
            message=message,
            scoring_version=scoring_version,
            policy_fingerprint=policy_fingerprint,
            commit_sha=commit_sha,
            repo_full_name=repo_full_name,
            default_branch=default_branch,
            repository_metadata=repository_metadata,
            scanner_coverage=scanner_coverage,
            ai_coverage=ai_coverage,
            warnings=warnings,
        )
        return await self._execute_atomic_rpc(scan_id, owner_user_id, rpc_payload)

    async def get_persisted_report_for_owner(
        self, scan_id: UUID, owner_user_id: UUID
    ) -> PersistedScanReport:
        """Retrieve a full scan report for its authenticated owner cleanly off the event loop."""

        def _fetch() -> PersistedScanReport:
            scan = self.scans_repo.get_by_id_for_owner(scan_id, owner_user_id)
            if scan is None:
                raw = self.scans_repo.get_by_id(scan_id)
                if raw is not None:
                    raise ScanOwnershipError()
                raise RecordNotFoundError(f"Scan {scan_id} was not found.")

            findings = self.findings_repo.list_by_scan(scan_id)
            breakdowns = self.score_breakdowns_repo.list_by_scan(scan_id)
            logs = self.scan_logs_repo.list_by_scan(scan_id)
            parsed_ai_cov: AIEnrichmentCoverage | None = None
            if scan.ai_coverage is not None:
                parsed_ai_cov = AIEnrichmentCoverage.model_validate(scan.ai_coverage)
            return PersistedScanReport(
                scan=scan,
                findings=findings,
                score_breakdowns=breakdowns,
                scan_logs=logs,
                ai_coverage=parsed_ai_cov,
            )

        return await run_db_operation(_fetch)
