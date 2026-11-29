"""Context-aware Unicode bidi control, zero-width char, and mixed-script identifier detector."""

import re
import unicodedata

from app.schemas.common import FindingType, Severity
from app.schemas.finding import ScannerFinding
from app.schemas.repository import FileClassification

# Bidi overrides & isolates (high spoofing / Trojan Source risk)
BIDI_OVERRIDES: frozenset[str] = frozenset(
    {
        *(chr(cp) for cp in range(0x202A, 0x202F)),  # LRE, RLE, PDF, LRO, RLO
        *(chr(cp) for cp in range(0x2066, 0x206A)),  # LRI, RLI, FSI, PDI
    }
)
# Directional marks that can legitimately appear in RTL prose
BIDI_MARKS: frozenset[str] = frozenset({"\u061c", "\u200e", "\u200f"})
ZERO_WIDTH_SUSPICIOUS: frozenset[str] = frozenset({"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"})

_WORD_TOKEN_RE = re.compile(r"[^\W\d_][\w]*", re.UNICODE)


def _char_script_family(ch: str) -> str | None:
    name = unicodedata.name(ch, "")
    if "LATIN" in name:
        return "LATIN"
    if "CYRILLIC" in name:
        return "CYRILLIC"
    if "GREEK" in name:
        return "GREEK"
    if "ARABIC" in name or "HEBREW" in name:
        return "RTL"
    return None


def _is_emoji_join_context(line: str, idx: int) -> bool:
    """Return True when U+200D ZWJ connects emoji/pictograph codepoints cleanly."""
    if line[idx] != "\u200d":
        return False
    neighbors: list[str] = []
    if idx > 0:
        neighbors.append(line[idx - 1])
    if idx + 1 < len(line):
        neighbors.append(line[idx + 1])
    return any(
        ord(ch) >= 0x1F000 or ord(ch) in {0xFE0F, 0xFE0E} or 0x2600 <= ord(ch) <= 0x27BF
        for ch in neighbors
    )


def _is_indic_or_rtl_joiner_context(line: str, idx: int) -> bool:
    """Return True when ZWJ/ZWNJ supports legitimate Arabic/Persian/Indic shaping."""
    if line[idx] not in {"\u200c", "\u200d"}:
        return False
    neighbors = line[max(0, idx - 1) : min(len(line), idx + 2)]
    return any(
        (0x0600 <= ord(ch) <= 0x06FF) or (0x0900 <= ord(ch) <= 0x0DFF)
        for ch in neighbors
        if ch not in {"\u200c", "\u200d"}
    )


def _classify_line_context(line: str, classification: FileClassification) -> str:
    stripped = line.lstrip()
    if classification == FileClassification.AI_CONFIG:
        return "ai_instruction"
    if classification == FileClassification.PYTHON and stripped.startswith("#"):
        return "comment"
    if classification in {FileClassification.JAVASCRIPT, FileClassification.TYPESCRIPT} and stripped.startswith(
        ("//", "/*", "*")
    ):
        return "comment"
    return "code_or_config"


def analyze_unicode_line(
    line: str,
    *,
    file_path: str,
    line_no: int,
    classification: FileClassification,
) -> ScannerFinding | None:
    """Inspect one line for deceptive Unicode controls or mixed-script identifiers.

    Emits strictly sanitized codepoint notation (``U+XXXX``) and never exposes raw
    deceptive control characters or unredacted credential literals.
    """
    line_ctx = _classify_line_context(line, classification)
    has_rtl_letters = any(_char_script_family(ch) == "RTL" for ch in line)

    issues: list[str] = []
    highest_severity = Severity.MEDIUM

    for idx, ch in enumerate(line):
        cp = ord(ch)
        if ch in BIDI_OVERRIDES:
            highest_severity = Severity.HIGH
            issues.append(f"U+{cp:04X} (bidi override/isolate in {line_ctx})")
        elif ch in BIDI_MARKS:
            # Directional marks alongside actual RTL natural-language text in comments/docs are benign
            if has_rtl_letters and line_ctx == "comment":
                continue
            if line_ctx == "code_or_config":
                highest_severity = Severity.HIGH
            issues.append(f"U+{cp:04X} (directional mark in {line_ctx})")
        elif ch in ZERO_WIDTH_SUSPICIOUS:
            if ch == "\ufeff" and line_no == 1 and idx == 0:
                continue
            if _is_emoji_join_context(line, idx) or _is_indic_or_rtl_joiner_context(line, idx):
                continue
            if line_ctx == "ai_instruction":
                highest_severity = Severity.HIGH
            issues.append(f"U+{cp:04X} (invisible zero-width/format char in {line_ctx})")

    # Heuristic mixed-script identifier detection (Latin + Cyrillic/Greek in the SAME token)
    for match in _WORD_TOKEN_RE.finditer(line):
        token = match.group(0)
        families = {_char_script_family(ch) for ch in token}
        families.discard(None)
        if "LATIN" in families and ("CYRILLIC" in families or "GREEK" in families):
            # Ignore tokens inside natural-language comments only? No: still note safely if outside pure emoji/prose,
            # or flag at MEDIUM heuristic without exposing raw token characters or potential secret literals!
            suspicious_cps = sorted(
                {f"U+{ord(ch):04X}" for ch in token if _char_script_family(ch) in {"CYRILLIC", "GREEK"}}
            )
            issues.append(
                f"mixed-script identifier (heuristic homoglyph mix at line {line_no}, "
                f"cols {match.start() + 1}..{match.end()}: {', '.join(suspicious_cps)})"
            )

    if not issues:
        return None

    deduped = list(dict.fromkeys(issues))
    return ScannerFinding(
        type=FindingType.HIDDEN_CHAR,
        severity=highest_severity,
        file=file_path,
        line=line_no,
        title="Suspicious Unicode control or mixed-script identifier detected",
        evidence="; ".join(deduped),
    )
