"""Context-aware Shannon entropy credential heuristic free from hash/UUID false positives."""

from dataclasses import dataclass
import math
import re

from app.scanners.secrets.patterns import (
    is_dynamic_env_reference,
    is_secret_variable_name,
    is_sensitive_filename,
    is_template_placeholder,
)

# Quoted 24+ char high-entropy token candidate or unquoted 24+ char .env token
QUOTED_ENTROPY_RE = re.compile(r"""(['"])([A-Za-z0-9_+/\-=]{24,256})\1""")
UNQUOTED_VALUE_RE = re.compile(r"""^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.\-]{1,64}\s*[:=]\s*([A-Za-z0-9_+/\-=]{24,256})\s*(?:#.*)?$""")

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]{24,128}$")
_CAMEL_WORD_RE = re.compile(r"^[A-Z][a-z]{2,}(?:[A-Z][a-z]{2,})+$")
_SNAKE_WORD_RE = re.compile(r"^[a-z]{2,}(?:_[a-z]{2,})+$")
_URL_PREFIX_RE = re.compile(r"^(?:https?://|ftp://|file://|mailto:|data:)", re.IGNORECASE)
_SRI_HASH_RE = re.compile(r"^sha(?:256|384|512)-[A-Za-z0-9+/=]{20,}$", re.IGNORECASE)


def shannon_entropy(value: str) -> float:
    """Return Shannon entropy in bits per character (0.0 for empty strings)."""
    if not value:
        return 0.0
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in (value.count(ch) for ch in set(value))
    )


@dataclass(frozen=True)
class EntropyMatch:
    """Sanitized high-entropy credential candidate with character offsets."""

    start: int
    end: int
    value_length: int
    entropy: float
    in_sensitive_file: bool
    has_secret_key_context: bool


def is_likely_benign_identifier(candidate: str, *, has_secret_key: bool) -> bool:
    """Filter out UUIDs, hex checksums, URLs, and normal multi-word identifiers."""
    if len(candidate) < 24 or len(set(candidate)) < 8:
        return True
    if is_dynamic_env_reference(candidate) or is_template_placeholder(candidate):
        return True
    if _UUID_RE.match(candidate) or _URL_PREFIX_RE.match(candidate) or _SRI_HASH_RE.match(candidate):
        return True
    if _CAMEL_WORD_RE.match(candidate) or _SNAKE_WORD_RE.match(candidate):
        return True
    # Common hex digests (MD5/SHA1/SHA256/git SHA) are ignored unless stored under a secret variable name
    if _PURE_HEX_RE.match(candidate) and not has_secret_key:
        return True
    return False


def find_contextual_entropy_matches(
    line: str,
    *,
    file_path: str,
    assigned_key: str | None = None,
) -> list[EntropyMatch]:
    """Detect high-entropy literals only when supported by sensitive file or variable context."""
    in_sensitive_file = is_sensitive_filename(file_path)
    has_secret_key = bool(assigned_key and is_secret_variable_name(assigned_key))

    # Conservative policy: require either a sensitive file (.env/secrets.*) OR a secret variable name
    if not in_sensitive_file and not has_secret_key:
        return []

    min_entropy = 3.8 if (in_sensitive_file and has_secret_key) else 4.0
    results: list[EntropyMatch] = []

    for match in QUOTED_ENTROPY_RE.finditer(line):
        candidate = match.group(2)
        if is_likely_benign_identifier(candidate, has_secret_key=has_secret_key):
            continue
        ent = shannon_entropy(candidate)
        if ent >= min_entropy:
            results.append(
                EntropyMatch(
                    start=match.start(2),
                    end=match.end(2),
                    value_length=len(candidate),
                    entropy=round(ent, 2),
                    in_sensitive_file=in_sensitive_file,
                    has_secret_key_context=has_secret_key,
                )
            )

    if not results and in_sensitive_file:
        unquoted = UNQUOTED_VALUE_RE.match(line)
        if unquoted:
            candidate = unquoted.group(1)
            if not is_likely_benign_identifier(candidate, has_secret_key=has_secret_key):
                ent = shannon_entropy(candidate)
                if ent >= min_entropy:
                    results.append(
                        EntropyMatch(
                            start=unquoted.start(1),
                            end=unquoted.end(1),
                            value_length=len(candidate),
                            entropy=round(ent, 2),
                            in_sensitive_file=in_sensitive_file,
                            has_secret_key_context=has_secret_key,
                        )
                    )

    return results
