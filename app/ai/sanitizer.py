"""Strict privacy-preserving input/output sanitization for AI finding enrichment."""

from dataclasses import dataclass
import re

from app.core.logging import redact_sensitive_text, sanitize_unicode_controls
from app.schemas.ai import LLMStructuredResponse
from app.schemas.common import FindingType
from app.schemas.scanner import AggregatedFinding

_ABS_PATH_RE = re.compile(r"(?:[A-Za-z]:\\[^\s'\"]+|/(?:tmp|var|home|Users|etc)/[^\s'\"]+)")
_PROHIBITED_OUTPUT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    re.compile(r"\b(?:sb_secret_|sbp_|sk-proj-|sk_live_|rk_live_)[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(?:curl|wget)\b[^\n|]{0,120}\|\s*(?:sh|bash|zsh|pwsh)"),
    re.compile(
        r"(?i)\b(?:i have (?:already )?(?:applied|fixed|modified|updated)|changes have been applied)\b"
    ),
)


class AIOutputValidationError(ValueError):
    """Raised when an LLM output fails schema, safety, or non-disclosure checks."""


@dataclass(frozen=True)
class SanitizedFindingInput:
    """Privacy-minimized finding metadata safe for LLM prompts (filenames/lines kept local)."""

    finding_type: str
    severity: str
    file_context: str
    sanitized_title: str
    sanitized_summary: str
    cache_signature: tuple[str, str, str, str]


def _classify_file_context(relative_path: str) -> str:
    lower = relative_path.lower()
    name = lower.rsplit("/", 1)[-1]
    if name == ".env" or name.startswith(".env."):
        return "environment_config"
    if name in {
        ".cursorrules",
        "claude.md",
        "agents.md",
        "gemini.md",
        "codex.md",
        "copilot-instructions.md",
        "mcp.json",
        "mcp_config.json",
    } or ".cursor/" in lower or ".github/instructions/" in lower:
        return "ai_configuration"
    if name in {
        "requirements.txt",
        "pyproject.toml",
        "poetry.lock",
        "uv.lock",
        "pipfile.lock",
        "package.json",
        "package-lock.json",
    }:
        return "dependency_manifest"
    if lower.endswith((".py", ".pyi")):
        return "python_source"
    if lower.endswith((".js", ".jsx", ".mjs", ".cjs")):
        return "javascript_source"
    if lower.endswith((".ts", ".tsx", ".mts", ".cts")):
        return "typescript_source"
    if lower.endswith((".json", ".yaml", ".yml", ".toml")):
        return "structured_config"
    return "repository_file"


def _scrub_text_for_llm(text: str, *, max_chars: int) -> str:
    cleaned = redact_sensitive_text(text)
    cleaned = sanitize_unicode_controls(cleaned)
    cleaned = _ABS_PATH_RE.sub("[LOCAL_PATH]", cleaned)
    # Neutralize structural tag brackets without stripping normal text meaning
    cleaned = cleaned.replace("```", "'''").replace("<", "[").replace(">", "]")
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 3].rstrip() + "..."
    return cleaned


def sanitize_finding_for_llm(
    finding: AggregatedFinding,
    *,
    max_input_chars: int = 800,
) -> SanitizedFindingInput:
    """Transform an AggregatedFinding into minimal allowlisted external prompt metadata.

    Exact filenames, line numbers, raw source lines, secret values, and AI prompt bodies
    remain local and are never transmitted to an external LLM.
    """
    file_ctx = _classify_file_context(finding.file)
    title_clean = _scrub_text_for_llm(finding.title, max_chars=min(200, max_input_chars // 2))

    if finding.type == FindingType.SECRET:
        # Strict privacy: never transmit any excerpt from secret findings externally
        summary_clean = (
            f"Structural credential detection in {file_ctx}; "
            "all matched credential text and surrounding lines withheld locally."
        )
    elif finding.type == FindingType.AI_CONFIG:
        # Strict prompt-injection & privacy barrier: do not transmit untrusted AI instruction text externally
        summary_clean = (
            f"Untrusted AI configuration directive detected in {file_ctx}; "
            "raw instruction content withheld locally."
        )
    else:
        summary_clean = _scrub_text_for_llm(
            finding.redacted_evidence,
            max_chars=max(100, max_input_chars - len(title_clean) - 40),
        )

    return SanitizedFindingInput(
        finding_type=finding.type.value,
        severity=finding.severity.value,
        file_context=file_ctx,
        sanitized_title=title_clean,
        sanitized_summary=summary_clean,
        cache_signature=(finding.type.value, finding.severity.value, title_clean, summary_clean),
    )


def _check_prohibited_raw_values(value: object) -> None:
    if isinstance(value, str):
        for pat in _PROHIBITED_OUTPUT_PATTERNS:
            if pat.search(value):
                raise AIOutputValidationError(
                    "LLM output contained prohibited credential pattern, unsafe command pipeline, or false patch claim."
                )
    elif isinstance(value, list):
        for item in value:
            _check_prohibited_raw_values(item)


def validate_and_sanitize_llm_output(raw_payload: object) -> LLMStructuredResponse:
    """Validate structured model JSON and reject credential leaks or prohibited claims."""
    if not isinstance(raw_payload, dict):
        raise AIOutputValidationError("LLM output payload must be a JSON object.")

    # Check raw output BEFORE schema field redaction masks secret prefixes
    for val in raw_payload.values():
        _check_prohibited_raw_values(val)

    try:
        validated = LLMStructuredResponse.model_validate(raw_payload)
    except Exception as exc:
        raise AIOutputValidationError("LLM JSON response failed strict schema validation.") from exc

    return LLMStructuredResponse(
        explanation=sanitize_unicode_controls(redact_sensitive_text(validated.explanation)),
        potential_impact=sanitize_unicode_controls(redact_sensitive_text(validated.potential_impact)),
        recommended_fix=sanitize_unicode_controls(redact_sensitive_text(validated.recommended_fix)),
        verification_steps=[
            sanitize_unicode_controls(redact_sensitive_text(step))
            for step in validated.verification_steps
        ],
        confidence_note=sanitize_unicode_controls(redact_sensitive_text(validated.confidence_note)),
    )
