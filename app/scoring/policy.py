"""Configurable trust scoring policy builders for VibeGuard."""

from app.core.config import Settings, get_settings
from app.schemas.scoring import (
    CategoryPenaltyCaps,
    ScoringPolicy,
    SeverityWeights,
    default_risk_bands,
)


def default_scoring_policy() -> ScoringPolicy:
    """Return the canonical vibeguard-v1.0 scoring policy."""
    return ScoringPolicy(
        scoring_version="vibeguard-v1.0",
        severity_weights=SeverityWeights(critical=25, high=15, medium=7, low=2),
        category_caps=CategoryPenaltyCaps(
            fake_package=40,
            typosquat=30,
            known_vuln=50,
            secret=50,
            insecure_pattern=40,
            hidden_char=25,
            ai_config=35,
        ),
        risk_bands=default_risk_bands(),
    )


def build_scoring_policy_from_settings(settings: Settings | None = None) -> ScoringPolicy:
    """Construct and validate a ScoringPolicy from backend Settings."""
    resolved = settings or get_settings()
    return ScoringPolicy(
        scoring_version=resolved.scoring_version,
        severity_weights=SeverityWeights(
            critical=resolved.score_weight_critical,
            high=resolved.score_weight_high,
            medium=resolved.score_weight_medium,
            low=resolved.score_weight_low,
        ),
        category_caps=CategoryPenaltyCaps(
            fake_package=resolved.score_cap_fake_package,
            typosquat=resolved.score_cap_typosquat,
            known_vuln=resolved.score_cap_known_vuln,
            secret=resolved.score_cap_secret,
            insecure_pattern=resolved.score_cap_insecure_pattern,
            hidden_char=resolved.score_cap_hidden_char,
            ai_config=resolved.score_cap_ai_config,
        ),
        risk_bands=default_risk_bands(),
    )
