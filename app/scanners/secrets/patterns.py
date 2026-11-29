"""Provider-specific, assignment, URL, weak-password, and placeholder classification rules."""

from dataclasses import dataclass
from pathlib import Path
import re

from app.schemas.common import Severity

# Explicit non-secret documentation/template strings (strictly excludes weak real passwords)
TEMPLATE_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "your_api_key",
        "your_api_key_here",
        "api_key_here",
        "your_password",
        "your_password_here",
        "your_secret",
        "your_secret_here",
        "your_token",
        "your_token_here",
        "your_access_token",
        "your_secret_key",
        "replace_this_with_your_secret",
        "replace_with_your_key",
        "insert_api_key_here",
        "insert_token_here",
        "insert_password_here",
        "<your-key>",
        "<your_key>",
        "<api-key>",
        "<api_key>",
        "<token>",
        "<secret>",
        "<password>",
        "placeholder",
        "redacted",
        "[redacted]",
        "undefined",
        "null",
        "none",
        "true",
        "false",
    }
)

_TEMPLATE_PHRASES: tuple[str, ...] = (
    "your_key",
    "your_token",
    "your_password",
    "your_secret",
    "your_api_key",
    "replace_me",
    "replace_this",
    "replace-this",
    "insert_key",
    "insert_token",
    "insert_api_key",
    "insert_password",
    "put_your",
    "enter_your",
    "paste_your",
)

# Actual weak / default hardcoded passwords that MUST NOT be suppressed as placeholders
WEAK_DEFAULT_PASSWORDS: frozenset[str] = frozenset(
    {
        "changeme",
        "change_me",
        "change-me",
        "change-this",
        "admin",
        "admin123",
        "admin@123",
        "root",
        "root123",
        "password",
        "password1",
        "password123",
        "passw0rd",
        "qwerty",
        "qwerty123",
        "letmein",
        "welcome",
        "123456",
        "12345678",
        "123456789",
        "1234567890",
        "abcdef123456",
        "secret",
        "secret123",
        "default",
        "test1234",
        "demo123",
        "demo1234",
    }
)

_SECRET_VAR_KEYWORDS: tuple[str, ...] = (
    "secret",
    "password",
    "passwd",
    "pwd",
    "token",
    "api_key",
    "apikey",
    "auth_key",
    "access_key",
    "private_key",
    "client_secret",
    "signing_key",
    "encryption_key",
    "webhook_secret",
    "service_role_key",
    "bearer",
    "credential",
)

_PASSWORD_VAR_NAMES: frozenset[str] = frozenset(
    {"password", "passwd", "pwd", "db_password", "database_password", "admin_password", "root_password"}
)

_SENSITIVE_FILENAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".env.local",
        ".env.production",
        ".env.staging",
        ".env.development",
        "secrets.json",
        "credentials.json",
        "secrets.yaml",
        "secrets.yml",
        "secrets.py",
        "settings.py",
        "config.json",
        "config.yaml",
        "config.yml",
    }
)

_EXAMPLE_FILE_MARKERS: tuple[str, ...] = (".example", ".sample", ".template", "readme", "docs/")


@dataclass(frozen=True)
class ProviderPatternRule:
    """Single compiled credential regex with rule metadata and specificity priority."""

    rule_id: str
    label: str
    pattern: re.Pattern[str]
    severity: Severity
    priority: int
    secret_group: int = 0


# Linear regexes without nested quantifiers; priority resolves overlapping detections
PROVIDER_RULES: tuple[ProviderPatternRule, ...] = (
    ProviderPatternRule(
        rule_id="private_key_header",
        label="Private key block header",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----"),
        severity=Severity.CRITICAL,
        priority=100,
    ),
    ProviderPatternRule(
        rule_id="aws_access_key_id",
        label="AWS access key ID",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        severity=Severity.HIGH,
        priority=95,
    ),
    ProviderPatternRule(
        rule_id="aws_secret_access_key",
        label="AWS secret access key",
        pattern=re.compile(
            r"""(?i)\baws[_-]?secret[_-]?access[_-]?key\b\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?"""
        ),
        severity=Severity.HIGH,
        priority=95,
        secret_group=1,
    ),
    ProviderPatternRule(
        rule_id="github_token",
        label="GitHub token",
        pattern=re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,100}|github_pat_[A-Za-z0-9_]{20,120})\b"),
        severity=Severity.HIGH,
        priority=95,
    ),
    ProviderPatternRule(
        rule_id="google_api_key",
        label="Google API key",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_\-]{30,80}\b"),
        severity=Severity.HIGH,
        priority=95,
    ),
    ProviderPatternRule(
        rule_id="slack_token",
        label="Slack token",
        pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,120}\b"),
        severity=Severity.HIGH,
        priority=95,
    ),
    ProviderPatternRule(
        rule_id="supabase_key",
        label="Supabase key or token",
        pattern=re.compile(r"\b(?:sb_secret_[A-Za-z0-9_\-]{16,120}|sbp_[A-Za-z0-9]{20,120})\b"),
        severity=Severity.HIGH,
        priority=95,
    ),
    ProviderPatternRule(
        rule_id="stripe_live_key",
        label="Stripe live secret key",
        pattern=re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,120}\b"),
        severity=Severity.HIGH,
        priority=95,
    ),
    ProviderPatternRule(
        rule_id="openai_api_key",
        label="OpenAI-style API key",
        pattern=re.compile(r"\b(?:sk-proj-[A-Za-z0-9_\-]{20,160}|sk-[A-Za-z0-9]{20,120})\b"),
        severity=Severity.HIGH,
        priority=92,
    ),
    ProviderPatternRule(
        rule_id="database_url_credential",
        label="Database connection URL with embedded password",
        pattern=re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqp|mssql)://[^:\s'\"/]{1,64}:([^@\s'\"]{1,128})@[^\s'\"]+"
        ),
        severity=Severity.HIGH,
        priority=90,
        secret_group=1,
    ),
    ProviderPatternRule(
        rule_id="jwt_literal",
        label="Hardcoded JSON Web Token (JWT)",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
        severity=Severity.HIGH,
        priority=88,
    ),
)

# Quoted assignments in Python / JS / TS / JSON / .env / YAML:
# group 1 = key/var name, group 2 = quote char, group 3 = value
QUOTED_ASSIGNMENT_RE = re.compile(
    r"""(?i)(?:^|[{\s,;])(?:(?:export|const|let|var)\s+)?['"]?([A-Za-z_][A-Za-z0-9_.\-]{1,64})['"]?(?:\s*:\s*[A-Za-z0-9_\[\]| ]+)?\s*[:=]\s*(['"])([^'"\n]{4,256})\2"""
)

# Unquoted env/YAML assignments (excludes URLs handled elsewhere, comments, variables like $FOO)
UNQUOTED_ASSIGNMENT_RE = re.compile(
    r"""(?i)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]{1,64})\s*[:=]\s*([^\s#'"`$][^\s#]{2,200})\s*(?:#.*)?$"""
)


def is_sensitive_filename(file_path: str) -> bool:
    """Return True when file path suggests environment/config/secret storage."""
    filename = Path(file_path).name.lower()
    return filename in _SENSITIVE_FILENAMES or (
        filename.startswith(".env.") and ".example" not in filename and ".sample" not in filename
    )


def is_example_or_doc_path(file_path: str) -> bool:
    """Return True for sample/template/documentation files where weak examples are expected."""
    lower = file_path.lower()
    return any(marker in lower for marker in _EXAMPLE_FILE_MARKERS)


def normalize_var_key(raw_key: str) -> str:
    """Normalize dotted/camelCase/kebab-case variable names for sensitivity checks."""
    # Insert underscores before uppercase runs in camelCase (apiKey -> api_key)
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw_key)
    return snake.replace("-", "_").replace(".", "_").lower()


def is_secret_variable_name(raw_key: str) -> bool:
    """Check whether a variable/property name implies credential storage."""
    normalized = normalize_var_key(raw_key)
    if normalized in _PASSWORD_VAR_NAMES:
        return True
    if any(kw in normalized for kw in _SECRET_VAR_KEYWORDS):
        # Suppress common benign token counters / UI labels like max_tokens, token_count
        if normalized.endswith(("_count", "_limit", "_length", "_size", "_ttl", "_type", "_name", "_header")):
            return False
        return True
    return False


def is_dynamic_env_reference(value: str) -> bool:
    """Return True if value looks like an env/template lookup expression, not a literal secret."""
    cleaned = value.strip()
    return (
        cleaned.startswith(("${", "$", "{{", "<%"))
        or (cleaned.startswith("<") and cleaned.endswith(">"))
        or "process.env." in cleaned
        or "os.environ" in cleaned
        or "os.getenv" in cleaned
    )


def is_template_placeholder(value: str) -> bool:
    """Return True only for unambiguous template placeholders (not weak real passwords)."""
    cleaned = value.strip().strip("\"'` ").lower()
    if not cleaned:
        return True
    if is_dynamic_env_reference(cleaned):
        return True
    if cleaned in WEAK_DEFAULT_PASSWORDS:
        return False
    if cleaned in TEMPLATE_PLACEHOLDERS:
        return True
    if any(phrase in cleaned for phrase in _TEMPLATE_PHRASES):
        return True
    # Pure repeated dummy masks like 'xxxxxxxx' or '********' (different from numeric weak passwords)
    if len(cleaned) >= 4 and len(set(cleaned)) <= 2 and cleaned[0] in {"x", "*", "?", "."}:
        return True
    return False


def is_weak_or_default_password(value: str, key_name: str | None = None) -> bool:
    """Identify weak/default hardcoded passwords such as 'changeme' or 'admin123'."""
    cleaned = value.strip().strip("\"'` ").lower()
    if cleaned in WEAK_DEFAULT_PASSWORDS:
        return True
    if key_name and normalize_var_key(key_name) in _PASSWORD_VAR_NAMES:
        if 4 <= len(cleaned) <= 7 and not is_template_placeholder(cleaned):
            return True
    return False
