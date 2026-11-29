"""Pydantic schemas for deterministic trust scoring policies, breakdowns, and results."""

from enum import Enum
import hashlib
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.logging import redact_sensitive_text
from app.schemas.common import FindingType, RiskLevel, ScoreAvailability, Severity
from app.schemas.scan import ScoreBreakdownItem, SeveritySummary
from app.schemas.scanner import ScannerCoverageReport


class SeverityWeights(BaseModel):
    """Configurable per-finding severity weights (must be positive and strictly ordered)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    critical: int = Field(default=25, ge=1, le=100)
    high: int = Field(default=15, ge=1, le=100)
    medium: int = Field(default=7, ge=1, le=100)
    low: int = Field(default=2, ge=1, le=100)

    @model_validator(mode="after")
    def _validate_strict_ordering(self) -> "SeverityWeights":
        if not (self.critical > self.high > self.medium > self.low > 0):
            raise ValueError(
                "Severity weights must be positive and strictly ordered: "
                "critical > high > medium > low."
            )
        return self

    def weight_for(self, severity: Severity) -> int:
        """Return configured penalty weight for a Severity enum."""
        return int(getattr(self, severity.value))


class CategoryPenaltyCaps(BaseModel):
    """Configurable maximum effective penalty caps per FindingType category."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    fake_package: int = Field(default=40, ge=0, le=100)
    typosquat: int = Field(default=30, ge=0, le=100)
    known_vuln: int = Field(default=50, ge=0, le=100)
    secret: int = Field(default=50, ge=0, le=100)
    insecure_pattern: int = Field(default=40, ge=0, le=100)
    hidden_char: int = Field(default=25, ge=0, le=100)
    ai_config: int = Field(default=35, ge=0, le=100)

    def cap_for(self, category: FindingType) -> int:
        """Return configured penalty cap for a FindingType enum."""
        return int(getattr(self, category.value))


class RiskBand(BaseModel):
    """Inclusive score range mapped to a prototype RiskLevel."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    min_score: int = Field(..., ge=0, le=100)
    max_score: int = Field(..., ge=0, le=100)
    risk_level: RiskLevel

    @model_validator(mode="after")
    def _validate_bounds(self) -> "RiskBand":
        if self.min_score > self.max_score:
            raise ValueError("RiskBand min_score must be <= max_score.")
        if self.risk_level == RiskLevel.UNAVAILABLE:
            raise ValueError("RiskBand cannot assign RiskLevel.UNAVAILABLE to a numeric range.")
        return self


def default_risk_bands() -> tuple[RiskBand, ...]:
    """Return the canonical prototype risk bands covering integers 0..100."""
    return (
        RiskBand(min_score=90, max_score=100, risk_level=RiskLevel.LOW_DETECTED_RISK),
        RiskBand(min_score=75, max_score=89, risk_level=RiskLevel.ELEVATED_DETECTED_RISK),
        RiskBand(min_score=50, max_score=74, risk_level=RiskLevel.MODERATE_DETECTED_RISK),
        RiskBand(min_score=25, max_score=49, risk_level=RiskLevel.HIGH_DETECTED_RISK),
        RiskBand(min_score=0, max_score=24, risk_level=RiskLevel.CRITICAL_DETECTED_RISK),
    )


def _compute_policy_fingerprint(
    *,
    scoring_version: str,
    severity_weights: SeverityWeights,
    category_caps: CategoryPenaltyCaps,
    risk_bands: tuple[RiskBand, ...],
) -> str:
    canonical_payload = {
        "scoring_version": scoring_version,
        "severity_weights": severity_weights.model_dump(),
        "category_caps": category_caps.model_dump(),
        "risk_bands": [
            {
                "min_score": band.min_score,
                "max_score": band.max_score,
                "risk_level": band.risk_level.value,
            }
            for band in sorted(risk_bands, key=lambda b: (b.min_score, b.max_score))
        ],
    }
    encoded = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


_DEFAULT_POLICY_FINGERPRINT = _compute_policy_fingerprint(
    scoring_version="vibeguard-v1.0",
    severity_weights=SeverityWeights(),
    category_caps=CategoryPenaltyCaps(),
    risk_bands=default_risk_bands(),
)


class ScoringPolicy(BaseModel):
    """Versioned, fingerprinted, validated deterministic trust scoring policy."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    scoring_version: str = Field(default="vibeguard-v1.0", min_length=1)
    severity_weights: SeverityWeights = Field(default_factory=SeverityWeights)
    category_caps: CategoryPenaltyCaps = Field(default_factory=CategoryPenaltyCaps)
    risk_bands: tuple[RiskBand, ...] = Field(default_factory=default_risk_bands)
    policy_fingerprint: str = ""
    is_custom_policy: bool = False

    @field_validator("scoring_version")
    @classmethod
    def _validate_version_not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("scoring_version must not be blank.")
        return cleaned

    @model_validator(mode="after")
    def _validate_bands_and_fingerprint(self) -> "ScoringPolicy":
        covered_by: dict[int, RiskLevel] = {}
        for band in self.risk_bands:
            for score in range(band.min_score, band.max_score + 1):
                if score in covered_by:
                    raise ValueError(f"Overlapping risk bands detected at score {score}.")
                covered_by[score] = band.risk_level

        missing = [score for score in range(0, 101) if score not in covered_by]
        if missing:
            raise ValueError(
                f"Risk bands must cover all integers 0..100 without gaps (missing e.g. {missing[0]})."
            )

        sorted_bands = tuple(
            sorted(self.risk_bands, key=lambda b: b.min_score, reverse=True)
        )
        fingerprint = _compute_policy_fingerprint(
            scoring_version=self.scoring_version,
            severity_weights=self.severity_weights,
            category_caps=self.category_caps,
            risk_bands=sorted_bands,
        )
        object.__setattr__(self, "risk_bands", sorted_bands)
        object.__setattr__(self, "policy_fingerprint", fingerprint)
        object.__setattr__(
            self,
            "is_custom_policy",
            fingerprint != _DEFAULT_POLICY_FINGERPRINT,
        )
        return self

    def classify_risk(self, score: int) -> RiskLevel:
        """Map an integer score (0..100) to its configured RiskLevel."""
        for band in self.risk_bands:
            if band.min_score <= score <= band.max_score:
                return band.risk_level
        raise ValueError(f"Score {score} out of 0..100 range.")


class CategoryScoreBreakdown(BaseModel):
    """Per-FindingType penalty accounting showing raw and capped penalties."""

    model_config = ConfigDict(extra="forbid")

    category: FindingType
    finding_count: int = Field(..., ge=0)
    raw_penalty: int = Field(..., ge=0)
    penalty_cap: int = Field(..., ge=0)
    effective_penalty: int = Field(..., ge=0)
    cap_applied: bool

    def to_score_breakdown_item(self) -> ScoreBreakdownItem:
        """Convert to API ScoreBreakdownItem using effective capped penalty."""
        return ScoreBreakdownItem(
            category=self.category.value,
            penalty=self.effective_penalty,
            finding_count=self.finding_count,
        )


class ScoringResult(BaseModel):
    """Structured deterministic trust scoring engine output."""

    model_config = ConfigDict(extra="forbid")

    trust_score: int | None = Field(default=None, ge=0, le=100)
    provisional_score: int | None = Field(default=None, ge=0, le=100)
    scoring_version: str = Field(..., min_length=1)
    policy_fingerprint: str = Field(..., min_length=64, max_length=64)
    is_custom_policy: bool = False
    total_findings: int = Field(..., ge=0)
    critical_finding_count: int = Field(..., ge=0)
    has_critical_findings: bool
    severity_summary: SeveritySummary
    category_breakdowns: list[CategoryScoreBreakdown]
    raw_total_penalty: int = Field(..., ge=0)
    total_effective_penalty: int = Field(..., ge=0)
    points_deducted: int = Field(..., ge=0, le=100)
    scanner_coverage: ScannerCoverageReport
    coverage_complete: bool
    score_availability: ScoreAvailability
    risk_level: RiskLevel
    risk_summary: str = Field(..., min_length=1)
    contains_mock_results: bool = False
    execution_provenance: Literal["production", "test_mock", "test_synthetic"] = "production"
    warnings: list[str] = Field(default_factory=list)

    @field_validator("warnings", mode="after")
    @classmethod
    def _redact_warnings(cls, values: list[str]) -> list[str]:
        return [redact_sensitive_text(item) for item in values]
