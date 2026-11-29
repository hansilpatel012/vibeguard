"""Shared enums, telemetry schemas, and base error schemas."""

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.logging import redact_sensitive_text


class FindingType(str, Enum):
    """Supported vulnerability finding categories from Section 5."""

    FAKE_PACKAGE = "fake_package"
    TYPOSQUAT = "typosquat"
    KNOWN_VULN = "known_vuln"
    SECRET = "secret"
    INSECURE_PATTERN = "insecure_pattern"
    HIDDEN_CHAR = "hidden_char"
    AI_CONFIG = "ai_config"


class Severity(str, Enum):
    """Supported vulnerability severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ScanStatus(str, Enum):
    """Lifecycle states for a scan job, distinguishing completed, partial, and failed."""

    PENDING = "pending"
    INGESTING = "ingesting"
    SCANNING = "scanning"
    SCORING = "scoring"
    ANALYZING = "analyzing"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class ScannerModuleStatus(str, Enum):
    """Execution outcome for an individual scanner module."""

    COMPLETED = "completed"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    SKIPPED = "skipped"
    UNAVAILABLE = "unavailable"


class ScoreAvailability(str, Enum):
    """Availability of the calculated trust score based on scanner coverage."""

    COMPLETE = "complete"
    PROVISIONAL = "provisional"
    UNAVAILABLE = "unavailable"


class RiskLevel(str, Enum):
    """Prototype risk classification bands."""

    LOW_DETECTED_RISK = "low_detected_risk"
    ELEVATED_DETECTED_RISK = "elevated_detected_risk"
    MODERATE_DETECTED_RISK = "moderate_detected_risk"
    HIGH_DETECTED_RISK = "high_detected_risk"
    CRITICAL_DETECTED_RISK = "critical_detected_risk"
    UNAVAILABLE = "unavailable"


class EnrichmentSource(str, Enum):
    """Origin of vulnerability explanation and remediation content."""

    LLM = "llm"
    RULE_BASED = "rule_based"


class EnrichmentStatus(str, Enum):
    """Status of enrichment for a single finding."""

    COMPLETED = "completed"
    FALLBACK = "fallback"
    UNAVAILABLE = "unavailable"


class AIEnrichmentCoverage(BaseModel):
    """Operational telemetry for AI enrichment kept strictly separate from scanner coverage."""

    model_config = ConfigDict(extra="forbid")

    provider_name: str = Field(..., min_length=1)
    model_name: str | None = None
    llm_enabled: bool = False
    external_consent_granted: bool = False
    total_findings: int = Field(default=0, ge=0)
    llm_eligible_findings: int = Field(default=0, ge=0)
    enriched_via_llm: int = Field(default=0, ge=0)
    enriched_via_fallback: int = Field(default=0, ge=0)
    unavailable_count: int = Field(default=0, ge=0)
    skipped_budget_count: int = Field(default=0, ge=0)
    cache_hits: int = Field(default=0, ge=0)
    requests_attempted: int = Field(default=0, ge=0)
    short_circuited: bool = False
    cancelled_or_timed_out: bool = False
    duration_seconds: float = Field(default=0.0, ge=0.0)
    warnings: list[str] = Field(default_factory=list)

    @field_validator("warnings", mode="after")
    @classmethod
    def _redact_warnings(cls, values: list[str]) -> list[str]:
        return [redact_sensitive_text(item) for item in values]


class ErrorResponse(BaseModel):
    """Sanitized API error payload."""

    error_code: str
    message: str
    details: list[dict[str, Any]] | None = Field(default=None)
