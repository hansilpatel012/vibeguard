"""Pydantic persistence models for Supabase tables with automatic redaction and report mapping."""

from datetime import datetime
import re
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.logging import redact_sensitive_text
from app.schemas.ai import AIEnrichmentCoverage, EnrichmentSource, EnrichmentStatus
from app.schemas.common import FindingType, ScanStatus, Severity
from app.schemas.scoring import RiskLevel, ScoreAvailability

_COMMIT_SHA_HEX_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


def validate_relative_repo_path(value: str) -> str:
    """Validate that a finding file path is a non-blank POSIX repository-relative path."""
    cleaned = redact_sensitive_text(value.strip())
    if not cleaned:
        raise ValueError("Finding file path must not be blank.")
    if (
        cleaned.startswith("/")
        or "\\" in cleaned
        or _DRIVE_PREFIX_RE.match(cleaned)
        or ".." in cleaned.split("/")
    ):
        raise ValueError("Finding file path must be a repository-relative POSIX path.")
    return cleaned


def _redact_json_value(value: Any) -> Any:
    """Recursively sanitize nested JSON-compatible structures for safe database persistence."""
    if isinstance(value, str):
        return redact_sensitive_text(value)
    if isinstance(value, list):
        return [_redact_json_value(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _redact_json_value(v) for k, v in value.items()}
    return value


class ScanCreateRecord(BaseModel):
    """Insert payload for public.scans."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    repo_url: str = Field(..., min_length=1)
    status: ScanStatus = ScanStatus.PENDING
    total_findings: int = Field(default=0, ge=0)
    scoring_version: str | None = None
    owner_user_id: UUID | None = None
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=256)
    repo_full_name: str | None = Field(default=None, min_length=1)
    default_branch: str | None = Field(default=None, min_length=1)
    commit_sha: str | None = None
    execution_provenance: Literal["production", "test_mock", "test_synthetic"] = "production"

    @field_validator("commit_sha")
    @classmethod
    def _validate_commit_sha(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if not _COMMIT_SHA_HEX_RE.match(normalized):
            raise ValueError("commit_sha must be a 40-character hexadecimal string.")
        return normalized


class ScanUpdateRecord(BaseModel):
    """Partial update payload for public.scans."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    status: ScanStatus | None = None
    trust_score: int | None = Field(default=None, ge=0, le=100)
    provisional_score: int | None = Field(default=None, ge=0, le=100)
    score_availability: ScoreAvailability | None = None
    risk_level: RiskLevel | None = None
    total_findings: int | None = Field(default=None, ge=0)
    scoring_version: str | None = None
    policy_fingerprint: str | None = None
    repo_full_name: str | None = None
    default_branch: str | None = None
    commit_sha: str | None = None
    repository_metadata: dict[str, Any] | None = None
    scanner_coverage: dict[str, Any] | None = None
    ai_coverage: dict[str, Any] | None = None
    warnings: list[str] | None = None
    report_digest: str | None = None
    execution_provenance: Literal["production", "test_mock", "test_synthetic"] | None = None
    completed_at: datetime | None = None

    @field_validator("commit_sha")
    @classmethod
    def _validate_commit_sha(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if not _COMMIT_SHA_HEX_RE.match(normalized):
            raise ValueError("commit_sha must be a 40-character hexadecimal string.")
        return normalized

    @field_validator("policy_fingerprint", "report_digest")
    @classmethod
    def _validate_sha256_hex(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if not _SHA256_HEX_RE.match(normalized):
            raise ValueError("Digest / fingerprint must be a 64-character hex SHA-256 string.")
        return normalized

    @field_validator("warnings", mode="after")
    @classmethod
    def _sanitize_warnings(cls, values: list[str] | None) -> list[str] | None:
        if values is None:
            return None
        return [redact_sensitive_text(item) for item in values]

    @field_validator("repository_metadata", "scanner_coverage", "ai_coverage", mode="after")
    @classmethod
    def _sanitize_json_dicts(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        return _redact_json_value(value)

    def to_update_dict(self) -> dict[str, Any]:
        """Return explicitly set fields (preserving explicit nulls like trust_score=None)."""
        return self.model_dump(mode="json", exclude_unset=True)


class ScanRecord(BaseModel):
    """Database row model for public.scans."""

    id: UUID
    repo_url: str
    status: ScanStatus
    owner_user_id: UUID | None = None
    idempotency_key: str | None = None
    repo_full_name: str | None = None
    default_branch: str | None = None
    commit_sha: str | None = None
    repository_metadata: dict[str, Any] | None = None
    trust_score: int | None = Field(default=None, ge=0, le=100)
    provisional_score: int | None = Field(default=None, ge=0, le=100)
    score_availability: ScoreAvailability | None = None
    risk_level: RiskLevel | None = None
    total_findings: int = Field(default=0, ge=0)
    scoring_version: str | None = None
    policy_fingerprint: str | None = None
    scanner_coverage: dict[str, Any] | None = None
    ai_coverage: dict[str, Any] | None = None
    warnings: list[str] = Field(default_factory=list)
    report_digest: str | None = None
    execution_provenance: Literal["production", "test_mock", "test_synthetic"] = "production"
    created_at: datetime
    completed_at: datetime | None = None

    @field_validator("warnings", mode="before")
    @classmethod
    def _coerce_null_warnings(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, list):
            return [redact_sensitive_text(str(item)) for item in value]
        return []


class FindingCreateRecord(BaseModel):
    """Insert payload for public.findings (enforces evidence redaction and relative path)."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    scan_id: UUID
    type: FindingType
    severity: Severity
    file: str = Field(..., min_length=1)
    line: int = Field(..., ge=0)
    title: str = Field(..., min_length=1)
    redacted_evidence: str = Field(..., min_length=1)
    explanation: str | None = None
    potential_impact: str | None = None
    recommended_fix: str | None = None
    verification_steps: list[str] = Field(default_factory=list)
    confidence_note: str | None = None
    fix_prompt: str | None = None
    enrichment_source: EnrichmentSource | None = None
    enrichment_status: EnrichmentStatus | None = None

    @field_validator("line", mode="before")
    @classmethod
    def _reject_boolean_line(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("line must be an integer >= 0, not a boolean.")
        return value

    @field_validator("file", mode="after")
    @classmethod
    def _validate_file_path(cls, value: str) -> str:
        return validate_relative_repo_path(value)

    @field_validator(
        "title",
        "redacted_evidence",
        "explanation",
        "potential_impact",
        "recommended_fix",
        "confidence_note",
        "fix_prompt",
        mode="after",
    )
    @classmethod
    def _sanitize_text_fields(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return redact_sensitive_text(value)

    @field_validator("verification_steps", mode="after")
    @classmethod
    def _sanitize_verification_steps(cls, values: list[str]) -> list[str]:
        return [redact_sensitive_text(item) for item in values if item and item.strip()]


class FindingUpdateRecord(BaseModel):
    """Partial update payload for public.findings."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    explanation: str | None = None
    potential_impact: str | None = None
    recommended_fix: str | None = None
    verification_steps: list[str] | None = None
    confidence_note: str | None = None
    fix_prompt: str | None = None
    enrichment_source: EnrichmentSource | None = None
    enrichment_status: EnrichmentStatus | None = None

    @field_validator(
        "explanation",
        "potential_impact",
        "recommended_fix",
        "confidence_note",
        "fix_prompt",
        mode="after",
    )
    @classmethod
    def _sanitize_text_fields(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return redact_sensitive_text(value)

    @field_validator("verification_steps", mode="after")
    @classmethod
    def _sanitize_steps(cls, values: list[str] | None) -> list[str] | None:
        if values is None:
            return None
        return [redact_sensitive_text(item) for item in values if item and item.strip()]

    def to_update_dict(self) -> dict[str, Any]:
        """Return explicitly set fields (preserving explicit nulls)."""
        return self.model_dump(mode="json", exclude_unset=True)


class FindingRecord(BaseModel):
    """Database row model for public.findings."""

    id: UUID
    scan_id: UUID
    type: FindingType
    severity: Severity
    file: str
    line: int = Field(..., ge=0)
    title: str
    redacted_evidence: str
    explanation: str | None = None
    potential_impact: str | None = None
    recommended_fix: str | None = None
    verification_steps: list[str] = Field(default_factory=list)
    confidence_note: str | None = None
    fix_prompt: str | None = None
    enrichment_source: EnrichmentSource | None = None
    enrichment_status: EnrichmentStatus | None = None
    created_at: datetime | None = None

    @field_validator("verification_steps", mode="before")
    @classmethod
    def _coerce_null_steps(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, list):
            return [redact_sensitive_text(str(item)) for item in value]
        return []


class ScoreBreakdownCreateRecord(BaseModel):
    """Insert/upsert payload for public.score_breakdowns."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    scan_id: UUID
    category: str = Field(..., min_length=1)
    penalty: int = Field(default=0, ge=0)
    raw_penalty: int = Field(default=0, ge=0)
    penalty_cap: int = Field(default=0, ge=0)
    cap_applied: bool = False
    finding_count: int = Field(default=0, ge=0)


class ScoreBreakdownUpdateRecord(BaseModel):
    """Partial update payload for public.score_breakdowns."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    penalty: int | None = Field(default=None, ge=0)
    raw_penalty: int | None = Field(default=None, ge=0)
    penalty_cap: int | None = Field(default=None, ge=0)
    cap_applied: bool | None = None
    finding_count: int | None = Field(default=None, ge=0)

    def to_update_dict(self) -> dict[str, Any]:
        """Return explicitly set fields (preserving explicit nulls)."""
        return self.model_dump(mode="json", exclude_unset=True)


class ScoreBreakdownRecord(BaseModel):
    """Database row model for public.score_breakdowns."""

    id: UUID
    scan_id: UUID
    category: str
    penalty: int = Field(..., ge=0)
    raw_penalty: int = Field(default=0, ge=0)
    penalty_cap: int = Field(default=0, ge=0)
    cap_applied: bool = False
    finding_count: int = Field(..., ge=0)

    @property
    def is_legacy_breakdown(self) -> bool:
        """Return True when row reflects Phase 2 schema defaults prior to raw/cap tracking."""
        return self.penalty > 0 and self.raw_penalty == 0 and self.penalty_cap == 0 and not self.cap_applied


class ScanLogCreateRecord(BaseModel):
    """Insert payload for public.scan_logs (enforces message sanitization)."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    scan_id: UUID
    stage: str = Field(..., min_length=1)
    status: str = Field(..., min_length=1)
    sanitized_message: str = Field(..., min_length=1)

    @field_validator("stage", "status", "sanitized_message", mode="after")
    @classmethod
    def _sanitize_log_fields(cls, value: str) -> str:
        return redact_sensitive_text(value)


class ScanLogUpdateRecord(BaseModel):
    """Partial update payload for public.scan_logs."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    status: str | None = Field(default=None, min_length=1)
    sanitized_message: str | None = Field(default=None, min_length=1)

    @field_validator("status", "sanitized_message", mode="after")
    @classmethod
    def _sanitize_log_fields(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return redact_sensitive_text(value)

    def to_update_dict(self) -> dict[str, Any]:
        """Return explicitly set fields (preserving explicit nulls)."""
        return self.model_dump(mode="json", exclude_unset=True)


class ScanLogRecord(BaseModel):
    """Database row model for public.scan_logs."""

    id: UUID
    scan_id: UUID
    stage: str
    status: str
    sanitized_message: str
    timestamp: datetime


class RpcBreakdownItem(BaseModel):
    """Canonical category breakdown entry transmitted to persist_final_scan_report RPC."""

    model_config = ConfigDict(extra="forbid")

    category: FindingType
    finding_count: int = Field(..., ge=0)
    raw_penalty: int = Field(..., ge=0)
    penalty_cap: int = Field(..., ge=0)
    effective_penalty: int = Field(..., ge=0)
    cap_applied: bool

    @model_validator(mode="after")
    def _check_arithmetic(self) -> "RpcBreakdownItem":
        if self.effective_penalty != min(self.raw_penalty, self.penalty_cap):
            raise ValueError("effective_penalty must equal min(raw_penalty, penalty_cap).")
        if self.cap_applied != (self.raw_penalty > self.penalty_cap):
            raise ValueError("cap_applied flag does not match raw_penalty > penalty_cap.")
        return self


class FinalReportRpcPayload(BaseModel):
    """Validated JSON-serializable arguments for public.persist_final_scan_report RPC."""

    model_config = ConfigDict(extra="forbid")

    p_scan_id: str
    p_expected_owner_user_id: str
    p_execution_provenance: Literal["production", "test_mock", "test_synthetic"]
    p_report_digest: str = Field(..., min_length=64, max_length=64)
    p_final_status: Literal["completed", "partial", "failed"]
    p_repo_full_name: str | None = None
    p_default_branch: str | None = None
    p_commit_sha: str | None = None
    p_repository_metadata: dict[str, Any] | None = None
    p_trust_score: int | None = Field(default=None, ge=0, le=100)
    p_provisional_score: int | None = Field(default=None, ge=0, le=100)
    p_score_availability: Literal["complete", "provisional", "unavailable"]
    p_risk_level: str
    p_scoring_version: str | None = None
    p_policy_fingerprint: str | None = None
    p_total_findings: int = Field(..., ge=0)
    p_scanner_coverage: dict[str, Any] | None = None
    p_ai_coverage: dict[str, Any] | None = None
    p_warnings: list[str] = Field(default_factory=list)
    p_findings: list[dict[str, Any]] = Field(default_factory=list)
    p_score_breakdowns: list[dict[str, Any]] = Field(default_factory=list)
    p_log_message: str


class PendingScanCreationResult(BaseModel):
    """Outcome of idempotent owner-scoped pending scan creation."""

    model_config = ConfigDict(extra="forbid")

    scan: ScanRecord
    created: bool
    idempotent_replay: bool = False


class PersistedFinalizationResult(BaseModel):
    """Outcome returned by atomic final scan report persistence."""

    model_config = ConfigDict(extra="forbid")

    scan_id: UUID
    status: ScanStatus
    persisted_findings: int = Field(..., ge=0)
    persisted_breakdowns: int = Field(..., ge=0)
    idempotent_replay: bool = False
    recovered_after_uncertainty: bool = False
    report_digest: str = Field(..., min_length=64, max_length=64)


class PersistedScanReport(BaseModel):
    """Full owner-scoped scan report hydrated from scans, findings, score_breakdowns, and scan_logs."""

    model_config = ConfigDict(extra="forbid")

    scan: ScanRecord
    findings: list[FindingRecord] = Field(default_factory=list)
    score_breakdowns: list[ScoreBreakdownRecord] = Field(default_factory=list)
    scan_logs: list[ScanLogRecord] = Field(default_factory=list)
    ai_coverage: AIEnrichmentCoverage | None = None
