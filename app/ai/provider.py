"""Provider-independent LLM interface, typed exceptions, and offline disabled provider."""

import threading
from typing import Protocol, runtime_checkable

from app.ai.sanitizer import SanitizedFindingInput
from app.schemas.ai import LLMStructuredResponse


class AIProviderError(Exception):
    """Base error for LLM enrichment provider operations."""


class AIProviderConfigOrAuthError(AIProviderError):
    """Raised on missing/invalid API credentials, model IDs, or non-retryable 4xx config errors."""


class AIProviderRateLimitError(AIProviderError):
    """Raised when an external LLM provider returns HTTP 429 or quota exhaustion."""


class AIProviderNetworkError(AIProviderError):
    """Raised on timeout, connection error, redirect refusal, or transient 5xx failure."""


class AIProviderBlockedOrInvalidError(AIProviderError):
    """Raised when model output is safety-blocked, truncated, oversized, or fails validation."""


@runtime_checkable
class LLMProvider(Protocol):
    """Asynchronous provider abstraction isolating AI enrichment from specific vendors."""

    provider_name: str
    model_name: str | None
    is_enabled: bool
    uses_mock_transport: bool

    async def enrich_finding(
        self,
        finding: SanitizedFindingInput,
        *,
        timeout_seconds: float,
        cancel_event: threading.Event | None = None,
    ) -> LLMStructuredResponse:
        """Request structured JSON enrichment for one sanitized finding."""
        ...

    async def aclose(self) -> None:
        """Close underlying network resources cleanly."""
        ...


class DisabledLLMProvider:
    """Explicit offline provider used when external AI enrichment is disabled."""

    provider_name = "disabled"
    model_name = None
    is_enabled = False
    uses_mock_transport = False

    async def enrich_finding(
        self,
        finding: SanitizedFindingInput,
        *,
        timeout_seconds: float,
        cancel_event: threading.Event | None = None,
    ) -> LLMStructuredResponse:
        raise AIProviderConfigOrAuthError("External LLM provider is disabled.")

    async def aclose(self) -> None:
        return None
