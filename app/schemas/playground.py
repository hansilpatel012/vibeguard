"""Request and response schemas for bounded ephemeral POST /playground static snippet analysis."""

from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.logging import redact_sensitive_text
from app.schemas.common import AIEnrichmentCoverage, RiskLevel, ScoreAvailability
from app.schemas.finding import FindingResponse
from app.schemas.scan import ScannerCoverage, ScoreBreakdownItem, SeveritySummary


class PlaygroundLanguage(str, Enum):
    """Supported static snippet formats in POST /playground."""

    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    ENV = "env"
    AI_CONFIG = "ai_config"


ALLOWED_PLAYGROUND_FILENAMES: dict[PlaygroundLanguage, tuple[str, ...]] = {
    PlaygroundLanguage.PYTHON: ("snippet.py", "app.py", "main.py"),
    PlaygroundLanguage.JAVASCRIPT: ("snippet.js", "index.js", "app.js"),
    PlaygroundLanguage.TYPESCRIPT: ("snippet.ts", "index.ts", "app.ts"),
    PlaygroundLanguage.ENV: (".env", ".env.example", ".env.local"),
    PlaygroundLanguage.AI_CONFIG: (".cursorrules", "CLAUDE.md", "AGENTS.md", ".windsurfrules"),
}


class PlaygroundScanRequest(BaseModel):
    """Ephemeral snippet analysis payload (no arbitrary filesystem paths or persistence)."""

    model_config = ConfigDict(extra="forbid")

    code: str = Field(..., min_length=1, description="Source snippet content to analyze statically.")
    language: PlaygroundLanguage
    filename: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        description="Optional whitelisted filename matching the selected language.",
    )
    allow_external_enrichment: bool = Field(
        default=False,
        description="Explicit request consent to use external LLM enrichment when enabled on the backend.",
    )

    @field_validator("code")
    @classmethod
    def _validate_non_blank_code(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("Playground code snippet must not contain NUL bytes.")
        if not value.strip():
            raise ValueError("Playground code snippet must not be whitespace-only.")
        return value

    @model_validator(mode="after")
    def _resolve_and_validate_filename(self) -> "PlaygroundScanRequest":
        allowed = ALLOWED_PLAYGROUND_FILENAMES[self.language]
        if self.filename is None:
            self.filename = allowed[0]
            return self

        cleaned = self.filename.strip()
        if cleaned not in allowed:
            raise ValueError(
                f"Unsupported filename for language '{self.language.value}'. Allowed: {', '.join(allowed)}."
            )
        self.filename = cleaned
        return self


class PlaygroundScanResponse(BaseModel):
    """Structured result of ephemeral playground snippet static analysis (not saved to history)."""

    language: PlaygroundLanguage
    filename: str
    is_repository_complete: Literal[False] = False
    persisted: Literal[False] = False
    applicable_scanners: list[str]
    unavailable_scanners: list[str]
    trust_score: Literal[None] = None
    provisional_score: int | None = Field(default=None, ge=0, le=100)
    score_availability: ScoreAvailability
    risk_level: RiskLevel
    scoring_version: str
    policy_fingerprint: str
    total_findings: int = Field(default=0, ge=0)
    severity_summary: SeveritySummary
    score_breakdown: list[ScoreBreakdownItem] = Field(default_factory=list)
    findings: list[FindingResponse] = Field(default_factory=list)
    scanner_coverage: ScannerCoverage
    ai_coverage: AIEnrichmentCoverage
    warnings: list[str] = Field(default_factory=list)
    disclaimers: list[str] = Field(default_factory=list)

    @field_validator("warnings", "disclaimers", mode="after")
    @classmethod
    def _sanitize_notes(cls, values: list[str]) -> list[str]:
        return [redact_sensitive_text(item) for item in values]
