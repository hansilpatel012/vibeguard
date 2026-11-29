"""Pydantic schemas for AI enrichment, coverage, and internal scan report assembly."""

from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.logging import redact_sensitive_text
from app.schemas.common import (
    AIEnrichmentCoverage,
    EnrichmentSource,
    EnrichmentStatus,
    FindingType,
    Severity,
)
from app.schemas.repository import GitHubRepoMetadata
from app.schemas.scoring import ScoringResult


class LLMStructuredResponse(BaseModel):
    """Strict schema validated against model JSON output (finding metadata excluded)."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    explanation: str = Field(..., min_length=10, max_length=2000)
    potential_impact: str = Field(..., min_length=10, max_length=1200)
    recommended_fix: str = Field(..., min_length=10, max_length=1500)
    verification_steps: list[str] = Field(..., min_length=1, max_length=6)
    confidence_note: str = Field(..., min_length=10, max_length=500)

    @field_validator("explanation", "potential_impact", "recommended_fix", "confidence_note", mode="after")
    @classmethod
    def _sanitize_text(cls, value: str) -> str:
        return redact_sensitive_text(value)

    @field_validator("verification_steps", mode="after")
    @classmethod
    def _sanitize_steps(cls, values: list[str]) -> list[str]:
        cleaned = [redact_sensitive_text(v.strip())[:300] for v in values if v and v.strip()]
        if not cleaned:
            raise ValueError("verification_steps must contain at least one non-empty step.")
        return cleaned


class FindingEnrichment(BaseModel):
    """Validated AI enrichment attached to an immutable aggregated scanner finding."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    finding_key: str = Field(..., min_length=1, max_length=64)
    finding_type: FindingType
    severity: Severity
    file: str = Field(..., min_length=1)
    line: int = Field(..., ge=0)
    title: str = Field(..., min_length=1)
    redacted_evidence: str = Field(..., min_length=1)
    explanation: str = Field(..., min_length=1)
    potential_impact: str = Field(..., min_length=1)
    recommended_fix: str = Field(..., min_length=1)
    verification_steps: list[str] = Field(default_factory=list)
    confidence_note: str = Field(..., min_length=1)
    fix_prompt: str = Field(..., min_length=1)
    enrichment_source: EnrichmentSource
    enrichment_status: EnrichmentStatus
    warnings: list[str] = Field(default_factory=list)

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
    def _redact_text_fields(cls, value: str) -> str:
        return redact_sensitive_text(value)

    @field_validator("verification_steps", "warnings", mode="after")
    @classmethod
    def _redact_list_fields(cls, values: list[str]) -> list[str]:
        return [redact_sensitive_text(v) for v in values]


class AIEnrichmentBatchResult(BaseModel):
    """Complete output returned by AIEnrichmentOrchestrator."""

    model_config = ConfigDict(extra="forbid")

    enrichments: list[FindingEnrichment] = Field(default_factory=list)
    coverage: AIEnrichmentCoverage
    warnings: list[str] = Field(default_factory=list)

    @field_validator("warnings", mode="after")
    @classmethod
    def _redact_warnings(cls, values: list[str]) -> list[str]:
        return [redact_sensitive_text(item) for item in values]


class CompleteScanReport(BaseModel):
    """Structured in-memory scan report combining ingestion, scoring, and AI enrichment."""

    model_config = ConfigDict(extra="forbid")

    metadata: GitHubRepoMetadata
    commit_sha: str = Field(..., min_length=40, max_length=40)
    scoring_result: ScoringResult
    ai_result: AIEnrichmentBatchResult
    execution_provenance: Literal["production", "test_mock", "test_synthetic"] = "production"
    workspace_cleaned: bool = True
    warnings: list[str] = Field(default_factory=list)

    @field_validator("warnings", mode="after")
    @classmethod
    def _redact_warnings(cls, values: list[str]) -> list[str]:
        return [redact_sensitive_text(item) for item in values]
