"""Pydantic schemas for scanner interfaces, coverage reports, and finding aggregation."""

from enum import Enum
from typing import TYPE_CHECKING, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.logging import redact_sensitive_text
from app.schemas.common import FindingType, ScannerModuleStatus, Severity
from app.schemas.finding import FindingResponse
from app.schemas.scan import SeveritySummary

if TYPE_CHECKING:
    from app.db.models import FindingCreateRecord


class ScannerId(str, Enum):
    """Canonical VibeGuard scanner identifiers across Phases 4 and 6."""

    PACKAGE_SCANNER = "package_scanner"
    SECRET_SCANNER = "secret_scanner"
    CODE_PATTERN_SCANNER = "code_pattern_scanner"
    HIDDEN_THREAT_SCANNER = "hidden_threat_scanner"


class ScannerExecutionLimits(BaseModel):
    """Resource and execution limits passed to scanners via ScannerContext."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    timeout_seconds: float = Field(..., gt=0)
    max_findings: int = Field(..., ge=1)
    max_file_size_bytes: int = Field(..., ge=1)


class ScannerMetadata(BaseModel):
    """Immutable descriptor for a registered scanner module."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    scanner_id: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    version: str = Field(..., min_length=1)
    supported_finding_types: tuple[FindingType, ...] = Field(..., min_length=1)
    timeout_seconds: int = Field(..., ge=1)
    is_mock: bool = False


class ScannerExecutionResult(BaseModel):
    """Outcome summary for a single expected or registered scanner."""

    model_config = ConfigDict(extra="forbid")

    scanner_id: str = Field(..., min_length=1)
    scanner_name: str = Field(..., min_length=1)
    scanner_version: str = Field(..., min_length=1)
    status: ScannerModuleStatus
    duration_seconds: float = Field(default=0.0, ge=0.0)
    valid_finding_count: int = Field(default=0, ge=0)
    rejected_finding_count: int = Field(default=0, ge=0)
    truncated: bool = False
    incomplete_checks: int = Field(default=0, ge=0)
    usable_analysis: bool = True
    coverage_details: dict[str, int] | None = None
    is_mock: bool = False
    warnings: list[str] = Field(default_factory=list)
    error: str | None = None

    @field_validator("warnings", mode="after")
    @classmethod
    def _redact_warnings(cls, values: list[str]) -> list[str]:
        return [redact_sensitive_text(item) for item in values]

    @field_validator("error", mode="after")
    @classmethod
    def _redact_error(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return redact_sensitive_text(value)


class ScannerCoverageReport(BaseModel):
    """Coverage accounting across all expected VibeGuard scanner categories."""

    model_config = ConfigDict(extra="forbid")

    total_expected_scanners: int = Field(..., ge=0)
    available_scanners: int = Field(..., ge=0)
    successful_scanners: int = Field(..., ge=0)
    failed_scanners: int = Field(..., ge=0)
    timed_out_scanners: int = Field(..., ge=0)
    skipped_scanners: int = Field(..., ge=0)
    unavailable_scanners: int = Field(..., ge=0)
    is_complete: bool
    scanner_results: list[ScannerExecutionResult] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    @field_validator("warnings", mode="after")
    @classmethod
    def _redact_warnings(cls, values: list[str]) -> list[str]:
        return [redact_sensitive_text(item) for item in values]


class AggregatedFinding(BaseModel):
    """Sanitized, deduplicated finding with internal scanner provenance (no raw secrets)."""

    model_config = ConfigDict(extra="forbid")

    type: FindingType
    severity: Severity
    file: str = Field(..., min_length=1)
    line: int = Field(..., ge=0)
    title: str = Field(..., min_length=1)
    redacted_evidence: str = Field(..., min_length=1)
    scanner_ids: tuple[str, ...] = Field(..., min_length=1)

    @field_validator("file", "title", "redacted_evidence", mode="after")
    @classmethod
    def _redact_fields(cls, value: str) -> str:
        return redact_sensitive_text(value)

    def to_finding_create_record(self, scan_id: UUID) -> "FindingCreateRecord":
        """Convert to a Supabase findings insert record (for Phase 5+ persistence)."""
        from app.db.models import FindingCreateRecord

        return FindingCreateRecord(
            scan_id=scan_id,
            type=self.type,
            severity=self.severity,
            file=self.file,
            line=self.line,
            title=self.title,
            redacted_evidence=self.redacted_evidence,
        )

    def to_finding_response(self) -> FindingResponse:
        """Convert to public API FindingResponse."""
        return FindingResponse(
            type=self.type,
            severity=self.severity,
            file=self.file,
            line=self.line,
            title=self.title,
            redacted_evidence=self.redacted_evidence,
        )


class AggregationSummary(BaseModel):
    """Aggregated findings collection with counts and deduplication statistics."""

    model_config = ConfigDict(extra="forbid")

    findings: list[AggregatedFinding] = Field(default_factory=list)
    total_valid_findings: int = Field(default=0, ge=0)
    total_rejected_findings: int = Field(default=0, ge=0)
    duplicates_removed: int = Field(default=0, ge=0)
    truncated_findings: int = Field(default=0, ge=0)
    severity_counts: SeveritySummary = Field(default_factory=SeveritySummary)
    category_counts: dict[FindingType, int] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)

    @field_validator("warnings", mode="after")
    @classmethod
    def _redact_warnings(cls, values: list[str]) -> list[str]:
        return [redact_sensitive_text(item) for item in values]


class OrchestrationResult(BaseModel):
    """In-memory scanner orchestration output handed to the Phase 5 scoring engine."""

    model_config = ConfigDict(extra="forbid")

    scan_id: UUID | None = None
    coverage: ScannerCoverageReport
    aggregation: AggregationSummary
    should_mark_partial: bool
    contains_mock_results: bool = False
    execution_provenance: Literal["production", "test_mock", "test_synthetic"] = "production"
    pipeline_duration_seconds: float = Field(..., ge=0.0)
    warnings: list[str] = Field(default_factory=list)

    @field_validator("warnings", mode="after")
    @classmethod
    def _redact_warnings(cls, values: list[str]) -> list[str]:
        return [redact_sensitive_text(item) for item in values]
