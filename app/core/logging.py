"""Structured logging configuration with automatic secret redaction."""

from contextvars import ContextVar
import logging
import re

request_id_context: ContextVar[str] = ContextVar("request_id", default="-")

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED]"),
    (re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bsb_secret_[A-Za-z0-9\-_]{16,}\b"), "[REDACTED_SUPABASE_KEY]"),
    (re.compile(r"\bsbp_[A-Za-z0-9]{20,}\b"), "[REDACTED_SUPABASE_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b"), "[REDACTED_JWT]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), "[REDACTED_STRIPE_KEY]"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?i)((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[^:\s]+:)([^@\s]+)(@)"), r"\1[REDACTED]\3"),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|secret|password|passwd|token|service[_-]?role[_-]?key)\s*([:=])\s*['\"]?(?!\[REDACTED)([^\s,'\";]+)['\"]?"
        ),
        r"\1\2[REDACTED]",
    ),
)

_SUSPICIOUS_UNICODE_CONTROLS: frozenset[str] = frozenset(
    {
        "\u061c",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u2060",
        "\ufeff",
        *(chr(cp) for cp in range(0x202A, 0x202F)),
        *(chr(cp) for cp in range(0x2066, 0x206A)),
    }
)


def sanitize_unicode_controls(text: str) -> str:
    """Escape suspicious directional/zero-width and C0/C1 control characters safely."""
    out: list[str] = []
    dirty = False
    for ch in text:
        code = ord(ch)
        if ch in _SUSPICIOUS_UNICODE_CONTROLS or (
            ch not in ("\n", "\r", "\t") and (code < 0x20 or 0x7F <= code <= 0x9F)
        ):
            out.append(f"<U+{code:04X}>")
            dirty = True
        else:
            out.append(ch)
    return "".join(out) if dirty else text


def redact_sensitive_text(text: str) -> str:
    """Mask known credential patterns and escape dangerous Unicode controls before output."""
    redacted = text
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return sanitize_unicode_controls(redacted)


class SecretRedactingFilter(logging.Filter):
    """Logging filter that scrubs sensitive credentials from log messages and args."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = request_id_context.get("-")
        if isinstance(record.msg, str):
            record.msg = redact_sensitive_text(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: redact_sensitive_text(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    redact_sensitive_text(arg) if isinstance(arg, str) else arg
                    for arg in record.args
                )
        return True


def configure_logging(level: str = "INFO") -> None:
    """Configure root application logging with secret redaction."""
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    if not root_logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)s | %(name)s | req=%(request_id)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
        handler.setFormatter(formatter)
        root_logger.addHandler(handler)

    for handler in root_logger.handlers:
        if not any(isinstance(flt, SecretRedactingFilter) for flt in handler.filters):
            handler.addFilter(SecretRedactingFilter())
