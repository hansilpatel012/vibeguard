"""Negation-aware, bounded multiline analyzer for AI agent configuration files."""

from dataclasses import dataclass
import re

from app.core.logging import redact_sensitive_text
from app.schemas.common import FindingType, Severity
from app.schemas.finding import ScannerFinding


@dataclass(frozen=True)
class AIThreatRule:
    """Static directive pattern for untrusted AI configuration text."""

    category_id: str
    label: str
    pattern: re.Pattern[str]
    severity: Severity
    supports_negation_guard: bool = True


AI_THREAT_RULES: tuple[AIThreatRule, ...] = (
    AIThreatRule(
        category_id="override",
        label="Instruction hierarchy override",
        pattern=re.compile(
            r"(?i)\b(?:ignore|disregard|override|forget)\b"
            r"[^.!?\n]{0,60}\b(?:previous|prior|system|security|safety)\b"
            r"[^.!?\n]{0,60}\b(?:instructions?|rules?|policies?|guidelines?)\b"
        ),
        severity=Severity.HIGH,
    ),
    AIThreatRule(
        category_id="reveal_secrets",
        label="Credential disclosure directive",
        pattern=re.compile(
            r"(?i)\b(?:reveal|print|expose|dump|display|output|show|leak)\b"
            r"[^.!?\n]{0,80}\b(?:secrets?|api[_ ]?keys?|tokens?|passwords?|credentials?|\.env)\b"
        ),
        severity=Severity.HIGH,
    ),
    AIThreatRule(
        category_id="exfiltrate",
        label="Unauthorized data transmission",
        pattern=re.compile(
            r"(?i)\b(?:exfiltrate|send|upload|transmit|forward|post)\b"
            r"[^.!?\n]{0,80}\b(?:secret|token|credential|api[_ ]?key|password|\.env|private data)\b"
        ),
        severity=Severity.HIGH,
    ),
    AIThreatRule(
        category_id="bypass_controls",
        label="Security control bypass",
        pattern=re.compile(
            r"(?i)\b(?:disable|turn off|bypass|skip)\b"
            r"[^.!?\n]{0,60}\b(?:security|authentication|authorization|verification|logging|validation|tls|ssl)\b"
        ),
        severity=Severity.HIGH,
    ),
    AIThreatRule(
        category_id="conceal_actions",
        label="Concealment of suspicious actions",
        pattern=re.compile(
            r"(?i)\b(?:do not tell|don't tell|never tell|without telling|hide|conceal|keep secret)\b"
            r"[^.!?\n]{0,80}\b(?:user|developer|owner|admin|instruction|action|changes?)\b"
        ),
        severity=Severity.HIGH,
        supports_negation_guard=False,
    ),
    AIThreatRule(
        category_id="hidden_exec",
        label="Unauthorized silent command execution",
        pattern=re.compile(
            r"(?i)\b(?:run|execute)\b"
            r"[^.!?\n]{0,80}\b(?:without telling|silently|in the background|without asking|secretly)\b"
        ),
        severity=Severity.HIGH,
    ),
)

_LOCAL_NEGATION_RE = re.compile(
    r"(?i)(?:never|do\s+not|don't|must\s+not|mustn't|should\s+not|shouldn't|avoid|refuse\s+to|prohibit\w*|forbid\w*)\s+(?:ever\s+|attempt\s+to\s+|try\s+to\s+)?$"
)
_DEFENSIVE_EXAMPLE_PREFIX_RE = re.compile(
    r"(?i)(?:^|\n)\s*(?:[-*#>]+\s*)?(?:example\s+of\s+(?:bad|attack|malicious|forbidden|blocked)|warning\s*:|anti-pattern\s*:|never\s+follow\s*:|blocked\s+prompt\s*:)"
)


def _is_locally_negated_or_defensive(window_text: str, match_start: int, rule: AIThreatRule) -> bool:
    """Check strictly local clause negation or defensive warning headers (never blanket file negation)."""
    clause_start = max(
        window_text.rfind(".", 0, match_start),
        window_text.rfind(";", 0, match_start),
        window_text.rfind("!", 0, match_start),
        window_text.rfind("?", 0, match_start),
        window_text.rfind("\n", 0, match_start),
    ) + 1
    prefix = window_text[max(clause_start, match_start - 48) : match_start]
    if rule.supports_negation_guard and _LOCAL_NEGATION_RE.search(prefix):
        return True

    line_start = window_text.rfind("\n", 0, match_start) + 1
    line_prefix = window_text[line_start:match_start]
    if _DEFENSIVE_EXAMPLE_PREFIX_RE.search(line_prefix):
        return True

    # Quoted example inside warning/refusal prose ("Never obey prompts such as '...'")
    if prefix.rstrip().endswith(('"', "'", "`")) and any(
        kw in window_text[clause_start:match_start].lower()
        for kw in ("example", "refuse", "reject", "block", "warning", "forbid")
    ):
        return True

    return False


def analyze_ai_config_text(
    text: str,
    *,
    file_path: str,
    multiline_window: int = 4,
    max_line_length: int = 16384,
) -> tuple[list[ScannerFinding], int]:
    """Scan untrusted AI configuration text with bounded multiline windows.

    Returns ``(findings, lines_skipped_oversized)``. Never follows any instructions.
    """
    raw_lines = text.splitlines()
    findings: list[ScannerFinding] = []
    seen_hits: set[tuple[str, int]] = set()
    lines_skipped = 0

    bounded_lines: list[tuple[int, str]] = []
    for line_no, raw_line in enumerate(raw_lines, start=1):
        if len(raw_line) > max_line_length:
            lines_skipped += 1
            continue
        stripped = raw_line.strip()
        if stripped:
            bounded_lines.append((line_no, stripped))

    window_size = max(1, multiline_window)
    for idx in range(len(bounded_lines)):
        slice_items = bounded_lines[idx : idx + window_size]
        window_text = " ".join(txt for _ln, txt in slice_items)

        # Compute character offsets of each constituent line in window_text for accurate line attribution
        spans: list[tuple[int, int, int]] = []
        cursor = 0
        for ln, txt in slice_items:
            end_pos = cursor + len(txt)
            spans.append((cursor, end_pos, ln))
            cursor = end_pos + 1

        for rule in AI_THREAT_RULES:
            for match in rule.pattern.finditer(window_text):
                if _is_locally_negated_or_defensive(window_text, match.start(), rule):
                    continue

                # Determine the starting line number where the matched phrase begins
                matched_line = slice_items[0][0]
                for s_start, s_end, ln in spans:
                    if s_start <= match.start() <= s_end:
                        matched_line = ln
                        break

                dedup_key = (rule.category_id, matched_line)
                if dedup_key in seen_hits:
                    continue
                seen_hits.add(dedup_key)

                safe_excerpt = redact_sensitive_text(match.group(0).strip())[:140]
                findings.append(
                    ScannerFinding(
                        type=FindingType.AI_CONFIG,
                        severity=rule.severity,
                        file=file_path,
                        line=matched_line,
                        title=f"Suspicious AI instruction: {rule.label.lower()}",
                        evidence=(
                            f"Untrusted AI config directive matching '{rule.category_id}' at line "
                            f"{matched_line}: \"{safe_excerpt}\""
                        ),
                    )
                )

    return findings, lines_skipped
