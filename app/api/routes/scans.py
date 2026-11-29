"""Authenticated scan submission, status polling, persisted report retrieval, and history routes."""

import re
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, status
from fastapi.responses import JSONResponse

from app.api.dependencies import (
    enforce_read_rate_limit,
    enforce_scan_rate_limit,
    get_job_manager,
    get_report_persistence_service,
)
from app.core.auth import AuthenticatedUser, get_current_user
from app.core.config import Settings, get_settings
from app.core.exceptions import VibeGuardError
from app.core.logging import redact_sensitive_text
from app.db.exceptions import RecordNotFoundError, ScanOwnershipError
from app.db.models import PersistedScanReport, ScanRecord
from app.db.report_persistence import ReportPersistenceService
from app.schemas.common import (
    ErrorResponse,
    RiskLevel,
    ScannerModuleStatus,
    ScanStatus,
    ScoreAvailability,
)
from app.schemas.finding import FindingResponse
from app.schemas.scan import (
    ScanCreateRequest,
    ScanHistoryItem,
    ScanHistoryResponse,
    ScanInitResponse,
    ScannerCoverage,
    ScanReportResponse,
    ScanStatusResponse,
    ScoreBreakdownItem,
    SeveritySummary,
)
from app.schemas.scanner import ScannerCoverageReport, ScannerId
from app.services.job_manager import ScanJobManager

router = APIRouter(tags=["Scans"])

_TERMINAL_STATUSES: frozenset[ScanStatus] = frozenset(
    {ScanStatus.COMPLETED, ScanStatus.PARTIAL, ScanStatus.FAILED}
)
_IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

_STAGE_DESCRIPTIONS: dict[ScanStatus, tuple[str, str]] = {
    ScanStatus.PENDING: ("pending", "Queued for repository ingestion"),
    ScanStatus.INGESTING: ("ingestion", "Validating and extracting repository snapshot"),
    ScanStatus.SCANNING: ("scanning", "Running static security scanners"),
    ScanStatus.SCORING: ("scoring", "Computing deterministic trust score"),
    ScanStatus.ANALYZING: ("analyzing", "Generating sanitized remediation guidance"),
    ScanStatus.COMPLETED: ("completed", "Scan completed with full deterministic coverage"),
    ScanStatus.PARTIAL: ("partial", "Scan completed with partial scanner coverage"),
    ScanStatus.FAILED: ("failed", "Scan failed or analysis coverage unavailable"),
}


def _build_status_response(scan: ScanRecord) -> ScanStatusResponse:
    stage_key, stage_label = _STAGE_DESCRIPTIONS.get(
        scan.status, (scan.status.value, "Processing scan")
    )
    return ScanStatusResponse(
        scan_id=scan.id,
        status=scan.status,
        current_stage=stage_key,
        stage_label=stage_label,
        is_terminal=(scan.status in _TERMINAL_STATUSES),
        warnings=list(scan.warnings),
        created_at=scan.created_at,
        completed_at=scan.completed_at,
    )


def _extract_scanner_coverage(scan: ScanRecord) -> ScannerCoverage:
    if isinstance(scan.scanner_coverage, dict):
        try:
            cov = ScannerCoverageReport.model_validate(scan.scanner_coverage)
            status_map = {item.scanner_id: item.status for item in cov.scanner_results}
            return ScannerCoverage(
                package_scanner=status_map.get(
                    ScannerId.PACKAGE_SCANNER.value, ScannerModuleStatus.UNAVAILABLE
                ),
                secret_scanner=status_map.get(
                    ScannerId.SECRET_SCANNER.value, ScannerModuleStatus.UNAVAILABLE
                ),
                code_pattern_scanner=status_map.get(
                    ScannerId.CODE_PATTERN_SCANNER.value, ScannerModuleStatus.UNAVAILABLE
                ),
                hidden_threat_scanner=status_map.get(
                    ScannerId.HIDDEN_THREAT_SCANNER.value, ScannerModuleStatus.UNAVAILABLE
                ),
                is_complete=cov.is_complete,
            )
        except Exception:
            pass

    return ScannerCoverage(
        package_scanner=ScannerModuleStatus.UNAVAILABLE,
        secret_scanner=ScannerModuleStatus.UNAVAILABLE,
        code_pattern_scanner=ScannerModuleStatus.UNAVAILABLE,
        hidden_threat_scanner=ScannerModuleStatus.UNAVAILABLE,
        is_complete=False,
    )


def _build_report_response(persisted: PersistedScanReport) -> ScanReportResponse:
    scan = persisted.scan
    severity_summary = SeveritySummary()
    for item in persisted.findings:
        sev_key = item.severity.value
        setattr(severity_summary, sev_key, getattr(severity_summary, sev_key) + 1)

    breakdowns = [
        ScoreBreakdownItem(
            category=item.category,
            penalty=item.penalty,
            raw_penalty=item.raw_penalty if not item.is_legacy_breakdown else None,
            penalty_cap=item.penalty_cap if not item.is_legacy_breakdown else None,
            cap_applied=item.cap_applied if not item.is_legacy_breakdown else None,
            finding_count=item.finding_count,
        )
        for item in persisted.score_breakdowns
    ]

    findings = [
        FindingResponse(
            id=item.id,
            type=item.type,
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
        for item in persisted.findings
    ]

    errors: list[str] = []
    if scan.status == ScanStatus.FAILED:
        for log_entry in persisted.scan_logs:
            if log_entry.status == ScanStatus.FAILED.value:
                errors.append(redact_sensitive_text(log_entry.sanitized_message))
        if not errors:
            errors.append("Scan failed or did not produce usable security analysis coverage.")

    score_availability = scan.score_availability
    risk_level = scan.risk_level
    trust_score = scan.trust_score
    provisional_score = scan.provisional_score
    if scan.status == ScanStatus.FAILED:
        trust_score = None
        provisional_score = None
        score_availability = ScoreAvailability.UNAVAILABLE
        risk_level = RiskLevel.UNAVAILABLE

    return ScanReportResponse(
        scan_id=scan.id,
        repo_url=scan.repo_url,
        repo_full_name=scan.repo_full_name,
        default_branch=scan.default_branch,
        commit_sha=scan.commit_sha,
        repository_metadata=scan.repository_metadata,
        status=scan.status,
        trust_score=trust_score,
        provisional_score=provisional_score,
        score_availability=score_availability,
        risk_level=risk_level,
        total_findings=scan.total_findings,
        scoring_version=scan.scoring_version,
        policy_fingerprint=scan.policy_fingerprint,
        severity_summary=severity_summary,
        score_breakdown=breakdowns,
        findings=findings,
        scanner_coverage=_extract_scanner_coverage(scan),
        ai_coverage=persisted.ai_coverage,
        warnings=list(scan.warnings),
        errors=errors,
        created_at=scan.created_at,
        completed_at=scan.completed_at,
    )


def _validate_idempotency_header(raw_header: str | None) -> str | None:
    if raw_header is None:
        return None
    cleaned = raw_header.strip()
    if not cleaned:
        raise VibeGuardError(
            "Idempotency-Key header must not be blank when supplied.",
            error_code="INVALID_IDEMPOTENCY_KEY",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )
    if not _IDEMPOTENCY_KEY_RE.match(cleaned):
        raise VibeGuardError(
            "Idempotency-Key header contains unsupported characters or exceeds 128 characters.",
            error_code="INVALID_IDEMPOTENCY_KEY",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )
    return cleaned


@router.post(
    "/scan",
    response_model=ScanInitResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Submit an authenticated GitHub repository security scan",
    responses={
        401: {"model": ErrorResponse, "description": "Authentication required or invalid token"},
        409: {"model": ErrorResponse, "description": "Idempotency-Key conflict with different request"},
        413: {"model": ErrorResponse, "description": "Request body exceeds configured byte limit"},
        422: {"model": ErrorResponse, "description": "Invalid repository URL, header, or body schema"},
        429: {"model": ErrorResponse, "description": "Rate limit or scan concurrency capacity exceeded"},
        503: {"model": ErrorResponse, "description": "Database or job queue unavailable"},
    },
)
async def create_scan(
    payload: ScanCreateRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
    _rate_limit: None = Depends(enforce_scan_rate_limit),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    persistence: ReportPersistenceService = Depends(get_report_persistence_service),
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> ScanInitResponse:
    """Create an owner-scoped pending scan and enqueue bounded asynchronous execution."""
    validated_key = _validate_idempotency_header(idempotency_key)
    submission = await job_manager.submit_scan(
        owner_user_id=current_user.user_id,
        repo_url=payload.repo_url,
        allow_external_enrichment=payload.allow_external_enrichment,
        idempotency_key=validated_key,
        persistence=persistence,
    )
    scan = submission.scan
    return ScanInitResponse(
        scan_id=scan.id,
        repo_url=scan.repo_url,
        status=scan.status,
        created_at=scan.created_at,
        status_url=f"/scan/{scan.id}/status",
        report_url=f"/scan/{scan.id}",
        idempotent_replay=submission.idempotent_replay,
    )


@router.get(
    "/scan/{scan_id}/status",
    response_model=ScanStatusResponse,
    summary="Poll authenticated scan lifecycle stage",
    responses={
        401: {"model": ErrorResponse, "description": "Authentication required or invalid token"},
        404: {"model": ErrorResponse, "description": "Scan not found for authenticated caller"},
        422: {"model": ErrorResponse, "description": "Invalid scan UUID format"},
        429: {"model": ErrorResponse, "description": "Read rate limit exceeded"},
        503: {"model": ErrorResponse, "description": "Database service unavailable"},
    },
)
async def get_scan_status(
    scan_id: UUID,
    current_user: AuthenticatedUser = Depends(get_current_user),
    _rate_limit: None = Depends(enforce_read_rate_limit),
    persistence: ReportPersistenceService = Depends(get_report_persistence_service),
) -> ScanStatusResponse:
    """Return owner-scoped stage-based progress without exposing cross-owner or ownerless scans."""
    scan = await persistence.get_scan_for_owner(scan_id, current_user.user_id)
    if scan is None:
        # Return consistent 404 for missing, cross-owner, and legacy ownerless scans
        raise RecordNotFoundError("Scan was not found.")
    return _build_status_response(scan)


@router.get(
    "/scan/{scan_id}",
    response_model=ScanReportResponse,
    summary="Retrieve persisted terminal security report or in-flight status",
    responses={
        200: {"model": ScanReportResponse, "description": "Finalized terminal security report"},
        202: {"model": ScanStatusResponse, "description": "Scan is still running; poll status endpoint"},
        401: {"model": ErrorResponse, "description": "Authentication required or invalid token"},
        404: {"model": ErrorResponse, "description": "Scan not found for authenticated caller"},
        422: {"model": ErrorResponse, "description": "Invalid scan UUID format"},
        429: {"model": ErrorResponse, "description": "Read rate limit exceeded"},
        503: {"model": ErrorResponse, "description": "Database service unavailable"},
    },
)
async def get_scan_report(
    scan_id: UUID,
    current_user: AuthenticatedUser = Depends(get_current_user),
    _rate_limit: None = Depends(enforce_read_rate_limit),
    persistence: ReportPersistenceService = Depends(get_report_persistence_service),
) -> ScanReportResponse | JSONResponse:
    """Return full owner-scoped report on terminal scans, or HTTP 202 status while running."""
    scan = await persistence.get_scan_for_owner(scan_id, current_user.user_id)
    if scan is None:
        raise RecordNotFoundError("Scan was not found.")

    if scan.status not in _TERMINAL_STATUSES:
        status_payload = _build_status_response(scan)
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content=status_payload.model_dump(mode="json"),
        )

    try:
        persisted = await persistence.get_persisted_report_for_owner(
            scan_id, current_user.user_id
        )
    except (RecordNotFoundError, ScanOwnershipError) as exc:
        raise RecordNotFoundError("Scan was not found.") from exc

    return _build_report_response(persisted)


@router.get(
    "/history",
    response_model=ScanHistoryResponse,
    summary="List paginated authenticated scan history",
    responses={
        401: {"model": ErrorResponse, "description": "Authentication required or invalid token"},
        422: {"model": ErrorResponse, "description": "Invalid pagination bounds"},
        429: {"model": ErrorResponse, "description": "Read rate limit exceeded"},
        503: {"model": ErrorResponse, "description": "Database service unavailable"},
    },
)
async def list_scan_history(
    limit: int | None = Query(default=None, ge=1),
    offset: int = Query(default=0, ge=0),
    current_user: AuthenticatedUser = Depends(get_current_user),
    _rate_limit: None = Depends(enforce_read_rate_limit),
    persistence: ReportPersistenceService = Depends(get_report_persistence_service),
    settings: Settings = Depends(get_settings),
) -> ScanHistoryResponse:
    """Return lightweight scan summaries belonging strictly to the authenticated caller."""
    effective_limit = (
        settings.history_default_limit if limit is None else limit
    )
    if effective_limit > settings.history_max_limit:
        raise VibeGuardError(
            f"History pagination limit must not exceed {settings.history_max_limit}.",
            error_code="INVALID_PAGINATION_LIMIT",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )
    if offset > settings.history_max_offset:
        raise VibeGuardError(
            f"History pagination offset must not exceed {settings.history_max_offset}.",
            error_code="INVALID_PAGINATION_OFFSET",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    rows = await persistence.list_scans_for_owner(
        current_user.user_id,
        limit=effective_limit + 1,
        offset=offset,
    )
    has_more = len(rows) > effective_limit
    page_rows = rows[:effective_limit]

    items = [
        ScanHistoryItem(
            scan_id=row.id,
            repo_url=row.repo_url,
            repo_full_name=row.repo_full_name,
            default_branch=row.default_branch,
            commit_sha=row.commit_sha,
            status=row.status,
            trust_score=row.trust_score,
            provisional_score=row.provisional_score,
            score_availability=row.score_availability,
            risk_level=row.risk_level,
            total_findings=row.total_findings,
            is_terminal=(row.status in _TERMINAL_STATUSES),
            created_at=row.created_at,
            completed_at=row.completed_at,
        )
        for row in page_rows
    ]

    return ScanHistoryResponse(
        items=items,
        limit=effective_limit,
        offset=offset,
        returned_count=len(items),
        has_more=has_more,
    )
