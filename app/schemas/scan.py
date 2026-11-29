"""Scan request, status, history, scoring breakdown, and report response schemas."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.logging import redact_sensitive_text
from app.schemas.common import (
    AIEnrichmentCoverage,
    RiskLevel,
    ScannerModuleStatus,
    ScanStatus,
    ScoreAvailability,
)
from app.schemas.finding import FindingResponse
from app.schemas.repository import validate_github_repo_url


class ScanCreateRequest(BaseModel):
    """Request payload for initiating a GitHub repository security scan."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    repo_url: str = Field(..., min_length=1, max_length=300)
    allow_external_enrichment: bool = Field(
        default=False,
        description="Explicit request consent to use external LLM enrichment when enabled on the backend.",
    )

    @field_validator("repo_url")
    @classmethod
    def _validate_github_repo_url(cls, value: str) -> str:
        return validate_github_repo_url(value).normalized_url


class ScanInitResponse(BaseModel):
    """Initial response returned when a scan request is accepted (HTTP 202)."""

    scan_id: UUID
    repo_url: str
    status: ScanStatus
    created_at: datetime
    status_url: str | None = None
    report_url: str | None = None
    idempotent_replay: bool = False


class ScanStatusResponse(BaseModel):
    """Stage-based progress and status response for an in-flight or terminal scan."""

    scan_id: UUID
    status: ScanStatus
    current_stage: str | None = None
    stage_label: str | None = None
    is_terminal: bool = False
    warnings: list[str] = Field(default_factory=list)
    created_at: datetime
    completed_at: datetime | None = None

    @field_validator("warnings", mode="after")
    @classmethod
    def _sanitize_warnings(cls, values: list[str]) -> list[str]:
        return [redact_sensitive_text(item) for item in values]


class SeveritySummary(BaseModel):
    """Counts of detected findings grouped by severity."""

    critical: int = Field(default=0, ge=0)
    high: int = Field(default=0, ge=0)
    medium: int = Field(default=0, ge=0)
    low: int = Field(default=0, ge=0)


class ScoreBreakdownItem(BaseModel):
    """Category-wise penalty summary produced by the deterministic scoring engine."""

    category: str = Field(..., min_length=1)
    penalty: int = Field(..., ge=0)
    raw_penalty: int | None = Field(default=None, ge=0)
    penalty_cap: int | None = Field(default=None, ge=0)
    cap_applied: bool | None = None
    finding_count: int = Field(..., ge=0)


class ScannerCoverage(BaseModel):
    """Per-scanner completion status to surface partial scan coverage transparently."""

    package_scanner: ScannerModuleStatus
    secret_scanner: ScannerModuleStatus
    code_pattern_scanner: ScannerModuleStatus
    hidden_threat_scanner: ScannerModuleStatus
    is_complete: bool


class ScanReportResponse(BaseModel):
    """Full structured security analysis report returned by GET /scan/{scan_id}."""

    scan_id: UUID
    repo_url: str
    repo_full_name: str | None = None
    default_branch: str | None = None
    commit_sha: str | None = None
    repository_metadata: dict[str, Any] | None = None
    status: ScanStatus
    trust_score: int | None = Field(default=None, ge=0, le=100)
    provisional_score: int | None = Field(default=None, ge=0, le=100)
    score_availability: ScoreAvailability | None = None
    risk_level: RiskLevel | None = None
    total_findings: int = Field(default=0, ge=0)
    scoring_version: str | None = None
    policy_fingerprint: str | None = None
    severity_summary: SeveritySummary
    score_breakdown: list[ScoreBreakdownItem] = Field(default_factory=list)
    findings: list[FindingResponse] = Field(default_factory=list)
    scanner_coverage: ScannerCoverage
    ai_coverage: AIEnrichmentCoverage | None = None
    warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    created_at: datetime
    completed_at: datetime | None = None

    @field_validator("warnings", "errors", mode="after")
    @classmethod
    def _sanitize_lists(cls, values: list[str]) -> list[str]:
        return [redact_sensitive_text(item) for item in values]


class ScanHistoryItem(BaseModel):
    """Lightweight owner-scoped scan summary returned by GET /history."""

    scan_id: UUID
    repo_url: str
    repo_full_name: str | None = None
    default_branch: str | None = None
    commit_sha: str | None = None
    status: ScanStatus
    trust_score: int | None = Field(default=None, ge=0, le=100)
    provisional_score: int | None = Field(default=None, ge=0, le=100)
    score_availability: ScoreAvailability | None = None
    risk_level: RiskLevel | None = None
    total_findings: int = Field(default=0, ge=0)
    is_terminal: bool = False
    created_at: datetime
    completed_at: datetime | None = None


class ScanHistoryResponse(BaseModel):
    """Paginated authenticated scan history response ordered newest-first."""

    items: list[ScanHistoryItem] = Field(default_factory=list)
    limit: int = Field(..., ge=1)
    offset: int = Field(..., ge=0)
    returned_count: int = Field(..., ge=0)
    has_more: bool = False
    pagination_note: str = (
        "Ordered deterministically by created_at DESC, id DESC; concurrent insertions may shift offset windows."
    )
