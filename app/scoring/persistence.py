"""Pure Supabase record mappers and non-destructive lifecycle helpers for Phase 5."""

import logging
from uuid import UUID

from app.core.logging import redact_sensitive_text
from app.db.exceptions import MockResultsPersistenceError
from app.db.models import ScanLogCreateRecord, ScanUpdateRecord, ScoreBreakdownCreateRecord
from app.db.repositories.scan_logs import ScanLogsRepository
from app.db.repositories.scans import ScansRepository
from app.schemas.common import ScanStatus
from app.schemas.scoring import ScoreAvailability, ScoringResult

logger = logging.getLogger(__name__)


def ensure_production_provenance(scoring_result: ScoringResult) -> None:
    """Reject synthetic or mock-originated scoring results before production persistence."""
    if scoring_result.contains_mock_results or scoring_result.execution_provenance != "production":
        raise MockResultsPersistenceError()


def build_scan_score_update(
    scoring_result: ScoringResult,
    *,
    status_override: ScanStatus | None = None,
    allow_mock_provenance: bool = False,
) -> ScanUpdateRecord:
    """Map ScoringResult into a ScanUpdateRecord (explicitly setting trust_score=None when provisional/unavailable)."""
    if not allow_mock_provenance:
        ensure_production_provenance(scoring_result)

    if status_override == ScanStatus.COMPLETED:
        raise ValueError(
            "Phase 5 mapping must not mark a scan completed before integrated pipeline execution."
        )

    official_score = (
        scoring_result.trust_score
        if scoring_result.score_availability == ScoreAvailability.COMPLETE
        else None
    )

    return ScanUpdateRecord(
        status=status_override,
        trust_score=official_score,
        total_findings=scoring_result.total_findings,
        scoring_version=scoring_result.scoring_version,
    )


def build_score_breakdown_records(
    scan_id: UUID,
    scoring_result: ScoringResult,
    *,
    allow_mock_provenance: bool = False,
) -> list[ScoreBreakdownCreateRecord]:
    """Map CategoryScoreBreakdown list into ScoreBreakdownCreateRecord rows using capped penalties."""
    if not allow_mock_provenance:
        ensure_production_provenance(scoring_result)

    return [
        ScoreBreakdownCreateRecord(
            scan_id=scan_id,
            category=item.category.value,
            penalty=item.effective_penalty,
            raw_penalty=item.raw_penalty,
            penalty_cap=item.penalty_cap,
            cap_applied=item.cap_applied,
            finding_count=item.finding_count,
        )
        for item in scoring_result.category_breakdowns
    ]


def build_scoring_log_record(
    scan_id: UUID,
    scoring_result: ScoringResult,
) -> ScanLogCreateRecord:
    """Build a sanitized scan_logs entry summarizing scoring stage output."""
    message = (
        f"Scoring ({scoring_result.scoring_version}) completed: "
        f"availability={scoring_result.score_availability.value}, "
        f"trust_score={scoring_result.trust_score}, "
        f"provisional_score={scoring_result.provisional_score}, "
        f"total_findings={scoring_result.total_findings}, "
        f"effective_penalty={scoring_result.total_effective_penalty}, "
        f"risk_level={scoring_result.risk_level.value}."
    )
    return ScanLogCreateRecord(
        scan_id=scan_id,
        stage="scoring",
        status=(
            "completed"
            if scoring_result.score_availability == ScoreAvailability.COMPLETE
            else scoring_result.score_availability.value
        ),
        sanitized_message=redact_sensitive_text(message),
    )


def record_scoring_lifecycle(
    scan_id: UUID,
    scoring_result: ScoringResult,
    *,
    scans_repo: ScansRepository | None = None,
    scan_logs_repo: ScanLogsRepository | None = None,
) -> ScanUpdateRecord:
    """Non-destructively update scan status to scoring and log progress (production provenance only)."""
    update_record = build_scan_score_update(
        scoring_result,
        status_override=ScanStatus.SCORING,
        allow_mock_provenance=False,
    )

    if scans_repo is not None:
        scans_repo.update(scan_id, update_record)

    if scan_logs_repo is not None:
        log_record = build_scoring_log_record(scan_id, scoring_result)
        scan_logs_repo.create(log_record)

    return update_record
