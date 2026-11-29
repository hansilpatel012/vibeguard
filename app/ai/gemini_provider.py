"""Google Gemini REST API provider over bounded HTTPX with strict schema & safety controls."""

import asyncio
import json
import logging
import re
import threading
import time
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from app.ai.prompts import SYSTEM_INSTRUCTION, build_llm_user_prompt
from app.ai.provider import (
    AIProviderBlockedOrInvalidError,
    AIProviderConfigOrAuthError,
    AIProviderNetworkError,
    AIProviderRateLimitError,
)
from app.ai.sanitizer import (
    AIOutputValidationError,
    SanitizedFindingInput,
    validate_and_sanitize_llm_output,
)
from app.core.config import Settings
from app.core.logging import redact_sensitive_text
from app.schemas.ai import LLMStructuredResponse

logger = logging.getLogger(__name__)

TRUSTED_GEMINI_HOST = "generativelanguage.googleapis.com"
_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,80}$")
_RETRYABLE_STATUS_CODES = frozenset({500, 502, 503, 504})
_BLOCKING_FINISH_REASONS = frozenset(
    {"SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "MAX_TOKENS", "OTHER"}
)

_GEMINI_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "OBJECT",
    "properties": {
        "explanation": {"type": "STRING"},
        "potential_impact": {"type": "STRING"},
        "recommended_fix": {"type": "STRING"},
        "verification_steps": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
        },
        "confidence_note": {"type": "STRING"},
    },
    "required": [
        "explanation",
        "potential_impact",
        "recommended_fix",
        "verification_steps",
        "confidence_note",
    ],
}


def validate_gemini_model_id(raw_model: str | None) -> str:
    """Validate configured Gemini model ID strictly before constructing API URLs."""
    if not raw_model or not raw_model.strip():
        raise AIProviderConfigOrAuthError("Gemini model identifier (LLM_MODEL) is not configured.")
    cleaned = raw_model.strip()
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned or not _MODEL_ID_RE.match(cleaned):
        raise AIProviderConfigOrAuthError(
            "Configured Gemini model identifier contains unsafe or invalid characters."
        )
    return cleaned


def _build_trusted_gemini_endpoint(model_id: str) -> str:
    url = f"https://{TRUSTED_GEMINI_HOST}/v1beta/models/{quote(model_id, safe='')}:generateContent"
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or (parsed.hostname or "").lower() != TRUSTED_GEMINI_HOST
        or parsed.port is not None
        or parsed.query
        or parsed.fragment
    ):
        raise AIProviderConfigOrAuthError("Untrusted Gemini API endpoint configuration rejected.")
    return url


class GeminiLLMProvider:
    """Async Google Gemini REST provider reusing HTTPX with strict budgets and safeguards."""

    provider_name = "gemini"

    def __init__(
        self,
        settings: Settings,
        *,
        deadline_monotonic: float | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._deadline = deadline_monotonic or (time.monotonic() + float(settings.ai_total_deadline_seconds))
        self._transport = transport
        self._max_requests = settings.ai_max_requests_per_scan
        self._max_response_bytes = settings.ai_max_response_bytes
        self._max_retries = settings.ai_http_retries
        self._requests_used = 0
        self._budget_lock = asyncio.Lock()
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(float(settings.llm_timeout_seconds)),
            follow_redirects=False,
            verify=True,
            trust_env=settings.http_trust_env,
            transport=transport,
        )

    @property
    def model_name(self) -> str | None:
        return self._settings.llm_model

    @property
    def is_enabled(self) -> bool:
        return True

    @property
    def uses_mock_transport(self) -> bool:
        return self._transport is not None

    @property
    def requests_used(self) -> int:
        return self._requests_used

    async def __aenter__(self) -> "GeminiLLMProvider":
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _acquire_budget(self) -> float:
        async with self._budget_lock:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0.05:
                raise AIProviderNetworkError("AI enrichment total deadline exhausted.")
            if self._requests_used >= self._max_requests:
                raise AIProviderRateLimitError("AI request budget for this scan has been exhausted.")
            self._requests_used += 1
            return min(float(self._settings.llm_timeout_seconds), remaining)

    async def enrich_finding(
        self,
        finding: SanitizedFindingInput,
        *,
        timeout_seconds: float,
        cancel_event: threading.Event | None = None,
    ) -> LLMStructuredResponse:
        """Call Gemini generateContent REST API using header authentication and structured schema."""
        if not self._settings.llm_api_key:
            raise AIProviderConfigOrAuthError("Gemini API key (LLM_API_KEY) is missing.")

        model_id = validate_gemini_model_id(self._settings.llm_model)
        endpoint = _build_trusted_gemini_endpoint(model_id)

        payload: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": SYSTEM_INSTRUCTION}]},
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": build_llm_user_prompt(finding)}],
                }
            ],
            "generationConfig": {
                "temperature": 0.2,
                "maxOutputTokens": self._settings.ai_max_output_tokens,
                "responseMimeType": "application/json",
                "responseSchema": _GEMINI_RESPONSE_SCHEMA,
            },
        }
        headers = {
            "x-goog-api-key": self._settings.llm_api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

        attempts = self._max_retries + 1
        last_exc: Exception | None = None

        for attempt in range(attempts):
            if cancel_event is not None and cancel_event.is_set():
                raise AIProviderNetworkError("AI enrichment cancelled.")

            req_timeout = min(timeout_seconds, await self._acquire_budget())
            try:
                async with self._client.stream(
                    "POST",
                    endpoint,
                    headers=headers,
                    json=payload,
                    timeout=httpx.Timeout(req_timeout),
                ) as response:
                    status = response.status_code
                    if 300 <= status < 400:
                        raise AIProviderNetworkError(
                            f"Gemini endpoint attempted unexpected HTTP redirect ({status}); rejected."
                        )
                    if status in (400, 401, 403, 404):
                        raise AIProviderConfigOrAuthError(
                            f"Gemini rejected request/configuration/model with HTTP {status}."
                        )
                    if status == 429:
                        last_exc = AIProviderRateLimitError("Gemini API returned HTTP 429 rate limit.")
                        if attempt + 1 < attempts and (self._deadline - time.monotonic()) > 1.0:
                            await asyncio.sleep(0.25)
                            continue
                        raise last_exc
                    if status in _RETRYABLE_STATUS_CODES:
                        last_exc = AIProviderNetworkError(f"Gemini transient HTTP {status}.")
                        if attempt + 1 < attempts and (self._deadline - time.monotonic()) > 0.5:
                            await asyncio.sleep(0.15)
                            continue
                        raise last_exc
                    if status >= 400:
                        raise AIProviderNetworkError(f"Gemini API failed with HTTP {status}.")

                    raw_len = response.headers.get("content-length")
                    if raw_len is not None:
                        try:
                            if int(raw_len) > self._max_response_bytes:
                                raise AIProviderBlockedOrInvalidError(
                                    "Gemini response Content-Length exceeded maximum allowed byte limit."
                                )
                        except ValueError:
                            pass

                    buf = bytearray()
                    async for chunk in response.aiter_bytes(chunk_size=16384):
                        if cancel_event is not None and cancel_event.is_set():
                            raise AIProviderNetworkError("AI enrichment cancelled during stream read.")
                        buf.extend(chunk)
                        if len(buf) > self._max_response_bytes:
                            raise AIProviderBlockedOrInvalidError(
                                "Gemini streamed response exceeded maximum allowed byte limit."
                            )

                    try:
                        parsed = json.loads(buf.decode("utf-8"))
                    except (UnicodeDecodeError, ValueError) as exc:
                        raise AIProviderBlockedOrInvalidError(
                            "Gemini returned malformed UTF-8 or non-JSON payload."
                        ) from exc

                    return _extract_and_validate_gemini_payload(parsed)

            except (
                AIProviderConfigOrAuthError,
                AIProviderRateLimitError,
                AIProviderBlockedOrInvalidError,
            ):
                raise
            except httpx.TimeoutException as exc:
                last_exc = AIProviderNetworkError("Gemini request timed out.")
                if attempt + 1 < attempts and (self._deadline - time.monotonic()) > 0.5:
                    continue
                raise last_exc from exc
            except httpx.HTTPError as exc:
                logger.warning("Gemini HTTP transport error: %s", redact_sensitive_text(str(exc)))
                last_exc = AIProviderNetworkError("Gemini HTTP transport error.")
                if attempt + 1 < attempts and (self._deadline - time.monotonic()) > 0.5:
                    continue
                raise last_exc from exc

        raise last_exc or AIProviderNetworkError("Gemini enrichment request failed.")


def _extract_and_validate_gemini_payload(body: object) -> LLMStructuredResponse:
    if not isinstance(body, dict):
        raise AIProviderBlockedOrInvalidError("Gemini root response must be a JSON object.")

    feedback = body.get("promptFeedback")
    if isinstance(feedback, dict) and feedback.get("blockReason"):
        raise AIProviderBlockedOrInvalidError(
            f"Gemini blocked prompt ({redact_sensitive_text(str(feedback['blockReason']))})."
        )

    candidates = body.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise AIProviderBlockedOrInvalidError("Gemini returned zero candidate responses.")

    first = candidates[0]
    if not isinstance(first, dict):
        raise AIProviderBlockedOrInvalidError("Gemini candidate entry had invalid structure.")

    finish_reason = str(first.get("finishReason") or "").strip().upper()
    if finish_reason and finish_reason in _BLOCKING_FINISH_REASONS:
        raise AIProviderBlockedOrInvalidError(
            f"Gemini candidate stopped with non-complete finishReason={finish_reason}."
        )

    content = first.get("content")
    parts = content.get("parts") if isinstance(content, dict) else None
    if not isinstance(parts, list) or not parts:
        raise AIProviderBlockedOrInvalidError("Gemini candidate omitted content parts.")

    text_chunks = [p.get("text") for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)]
    combined_text = "".join(text_chunks).strip()
    if not combined_text:
        raise AIProviderBlockedOrInvalidError("Gemini candidate contained empty response text.")

    try:
        inner_json = json.loads(combined_text)
    except ValueError as exc:
        raise AIProviderBlockedOrInvalidError("Gemini content text was not valid JSON.") from exc

    try:
        return validate_and_sanitize_llm_output(inner_json)
    except AIOutputValidationError as exc:
        raise AIProviderBlockedOrInvalidError(str(exc)) from exc
