"""Shared scanner finding contract and redacted API finding schema."""

from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.logging import redact_sensitive_text
from app.schemas.common import EnrichmentSource, EnrichmentStatus, FindingType, Severity


class ScannerFinding(BaseModel):
    """
    Shared contract every scanner module (Member 1 & Member 2) must return.

    Line convention:
    - line == 0: file-level or manifest-wide finding without a specific line location.
    - line >= 1: specific source code line number.
    - line < 0: rejected.
    """

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    type: FindingType
    severity: Severity
    file: str = Field(..., min_length=1)
    line: int = Field(
        ...,
        ge=0,
        description="Source line number (>= 1), or 0 for file-level/manifest-wide findings.",
    )
    title: str = Field(..., min_length=1)
    evidence: str = Field(..., min_length=1)

    @field_validator("line", mode="before")
    @classmethod
    def _reject_boolean_line(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("line must be an integer >= 0, not a boolean.")
        return value


class FindingResponse(BaseModel):
    """Sanitized finding returned by API endpoints and stored in the database."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    id: UUID | None = None
    type: FindingType
    severity: Severity
    file: str = Field(..., min_length=1)
    line: int = Field(
        ...,
        ge=0,
        description="Source line number (>= 1), or 0 for file-level/manifest-wide findings.",
    )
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

    @field_validator(
        "file",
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
    def _redact_text_fields(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return redact_sensitive_text(value)

    @field_validator("verification_steps", mode="after")
    @classmethod
    def _redact_verification_steps(cls, values: list[str]) -> list[str]:
        return [redact_sensitive_text(item) for item in values if item and item.strip()]
