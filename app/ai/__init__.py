"""VibeGuard AI enrichment, prompt security, Gemini provider, and offline fallback package."""

from app.ai.fallback import generate_rule_based_enrichment
from app.ai.gemini_provider import GeminiLLMProvider, validate_gemini_model_id
from app.ai.orchestrator import AIEnrichmentOrchestrator
from app.ai.prompts import build_llm_user_prompt, build_local_fix_prompt
from app.ai.provider import (
    AIProviderBlockedOrInvalidError,
    AIProviderConfigOrAuthError,
    AIProviderError,
    AIProviderNetworkError,
    AIProviderRateLimitError,
    DisabledLLMProvider,
    LLMProvider,
)
from app.ai.sanitizer import (
    AIOutputValidationError,
    SanitizedFindingInput,
    sanitize_finding_for_llm,
    validate_and_sanitize_llm_output,
)

__all__ = [
    "AIEnrichmentOrchestrator",
    "AIOutputValidationError",
    "AIProviderBlockedOrInvalidError",
    "AIProviderConfigOrAuthError",
    "AIProviderError",
    "AIProviderNetworkError",
    "AIProviderRateLimitError",
    "DisabledLLMProvider",
    "GeminiLLMProvider",
    "LLMProvider",
    "SanitizedFindingInput",
    "build_llm_user_prompt",
    "build_local_fix_prompt",
    "generate_rule_based_enrichment",
    "sanitize_finding_for_llm",
    "validate_and_sanitize_llm_output",
    "validate_gemini_model_id",
]
