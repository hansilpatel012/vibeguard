"""Production SecretScanner adapter implementing context-bounded credential detection."""

from dataclasses import dataclass
import time

from app.core.config import Settings, get_settings
from app.core.logging import redact_sensitive_text
from app.ingestion.exceptions import FileReadLimitError
from app.schemas.common import FindingType, Severity
from app.schemas.finding import ScannerFinding
from app.schemas.scanner import ScannerId
from app.scanners.base import ScannerRunOutput, SyncScannerAdapter
from app.scanners.context import ScannerContext
from app.scanners.exceptions import ScannerCancelledError
from app.scanners.secrets.entropy import find_contextual_entropy_matches
from app.scanners.secrets.patterns import (
    PROVIDER_RULES,
    QUOTED_ASSIGNMENT_RE,
    UNQUOTED_ASSIGNMENT_RE,
    is_dynamic_env_reference,
    is_example_or_doc_path,
    is_secret_variable_name,
    is_sensitive_filename,
    is_template_placeholder,
    is_weak_or_default_password,
    normalize_var_key,
)

_SEVERITY_PRIORITY: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
}


@dataclass(frozen=True)
class _LineDetection:
    start: int
    end: int
    priority: int
    severity: Severity
    title: str
    evidence: str


def _overlaps(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start < b_end and b_start < a_end


def scan_line_for_secrets(
    line: str,
    *,
    file_path: str,
    line_no: int,
) -> list[ScannerFinding]:
    """Detect non-overlapping suspected credentials on one bounded line with safe evidence."""
    detections: list[_LineDetection] = []
    in_sensitive_file = is_sensitive_filename(file_path)
    in_example_doc = is_example_or_doc_path(file_path)

    # 1. Provider-specific formats & private keys / DB URLs (never verify externally)
    for rule in PROVIDER_RULES:
        for match in rule.pattern.finditer(line):
            start = match.start(rule.secret_group)
            end = match.end(rule.secret_group)
            val = match.group(rule.secret_group)
            if not val or is_template_placeholder(val):
                continue
            detections.append(
                _LineDetection(
                    start=start,
                    end=end,
                    priority=rule.priority,
                    severity=rule.severity,
                    title=f"Suspected {rule.label} detected",
                    evidence=(
                        f"{rule.label} pattern matched at line {line_no}, cols {start + 1}..{end} "
                        f"(length {len(val)}; static pattern only, not verified active): [REDACTED]"
                    ),
                )
            )

    # 2. Extract assignment key context (quoted & unquoted .env / Python / JS / TS / JSON / YAML)
    assigned_key: str | None = None

    for assign in QUOTED_ASSIGNMENT_RE.finditer(line):
        key = assign.group(1)
        val = assign.group(3)
        assigned_key = key
        start, end = assign.start(3), assign.end(3)

        if is_template_placeholder(val) or is_dynamic_env_reference(val):
            continue

        normalized_key = normalize_var_key(key)
        is_secret_key = is_secret_variable_name(key)
        is_weak_pw = is_weak_or_default_password(val, key_name=key)

        if is_weak_pw and is_secret_key and not in_example_doc:
            detections.append(
                _LineDetection(
                    start=start,
                    end=end,
                    priority=75,
                    severity=Severity.HIGH if in_sensitive_file else Severity.MEDIUM,
                    title=f"Weak or default credential assigned to '{normalized_key}'",
                    evidence=(
                        f"Hardcoded weak/default credential assignment to '{normalized_key}' "
                        f"at line {line_no}, cols {start + 1}..{end} (length {len(val)}): [REDACTED]"
                    ),
                )
            )
        elif is_secret_key and len(val) >= 8:
            # Skip obvious natural-language spaces unless sensitive file or explicit password/secret
            if " " in val and not in_sensitive_file and "password" not in normalized_key:
                continue
            detections.append(
                _LineDetection(
                    start=start,
                    end=end,
                    priority=70,
                    severity=Severity.HIGH,
                    title=f"Suspected hardcoded credential in '{normalized_key}' assignment",
                    evidence=(
                        f"Sensitive assignment '{normalized_key}' matched at line {line_no}, "
                        f"cols {start + 1}..{end} (length {len(val)}; heuristic only): [REDACTED]"
                    ),
                )
            )

    unquoted_match = UNQUOTED_ASSIGNMENT_RE.match(line)
    if unquoted_match:
        key = unquoted_match.group(1)
        val = unquoted_match.group(2)
        if assigned_key is None:
            assigned_key = key
        start, end = unquoted_match.start(2), unquoted_match.end(2)

        # Avoid treating code references, JSON braces, YAML nested mappings, or plain booleans/numbers as unquoted secrets
        if (
            is_secret_variable_name(key)
            and not is_template_placeholder(val)
            and not is_dynamic_env_reference(val)
            and not val.startswith(("{", "[", "(", "process.", "os.", "settings.", "config."))
        ):
            normalized_key = normalize_var_key(key)
            if is_weak_or_default_password(val, key_name=key) and not in_example_doc:
                detections.append(
                    _LineDetection(
                        start=start,
                        end=end,
                        priority=74,
                        severity=Severity.HIGH if in_sensitive_file else Severity.MEDIUM,
                        title=f"Weak or default unquoted credential assigned to '{normalized_key}'",
                        evidence=(
                            f"Unquoted weak/default credential in '{normalized_key}' at line {line_no}, "
                            f"cols {start + 1}..{end} (length {len(val)}): [REDACTED]"
                        ),
                    )
                )
            elif len(val) >= 8 and (in_sensitive_file or file_path.lower().endswith((".yml", ".yaml", ".env"))):
                detections.append(
                    _LineDetection(
                        start=start,
                        end=end,
                        priority=68,
                        severity=Severity.HIGH,
                        title=f"Suspected unquoted credential in '{normalized_key}' assignment",
                        evidence=(
                            f"Unquoted sensitive assignment '{normalized_key}' at line {line_no}, "
                            f"cols {start + 1}..{end} (length {len(val)}): [REDACTED]"
                        ),
                    )
                )

    # 3. Context-aware Shannon entropy fallback
    for ent in find_contextual_entropy_matches(line, file_path=file_path, assigned_key=assigned_key):
        title = (
            "Suspected high-entropy credential in sensitive file"
            if ent.in_sensitive_file
            else "Suspected high-entropy credential in sensitive assignment"
        )
        detections.append(
            _LineDetection(
                start=ent.start,
                end=ent.end,
                priority=50,
                severity=Severity.MEDIUM,
                title=title,
                evidence=(
                    f"High-entropy string (entropy={ent.entropy:.2f}, length={ent.value_length}) "
                    f"at line {line_no}, cols {ent.start + 1}..{ent.end}: [REDACTED]"
                ),
            )
        )

    # Deduplicate overlapping rules for the same credential occurrence while keeping distinct ones
    selected: list[_LineDetection] = []
    for cand in sorted(
        detections,
        key=lambda d: (-d.priority, -_SEVERITY_PRIORITY[d.severity], d.start, -(d.end - d.start)),
    ):
        if any(_overlaps(cand.start, cand.end, prev.start, prev.end) for prev in selected):
            continue
        selected.append(cand)

    selected.sort(key=lambda d: d.start)
    return [
        ScannerFinding(
            type=FindingType.SECRET,
            severity=item.severity,
            file=file_path,
            line=line_no,
            title=item.title,
            evidence=item.evidence,
        )
        for item in selected
    ]


class SecretScanner(SyncScannerAdapter):
    """Production Member 2 scanner detecting hardcoded secrets with safe evidence and budgets."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    @property
    def scanner_id(self) -> str:
        return ScannerId.SECRET_SCANNER.value

    @property
    def name(self) -> str:
        return "Secret & Credential Scanner"

    @property
    def version(self) -> str:
        return "1.0.0"

    @property
    def supported_finding_types(self) -> tuple[FindingType, ...]:
        return (FindingType.SECRET,)

    @property
    def is_mock(self) -> bool:
        return False

    def scan_sync(self, context: ScannerContext) -> ScannerRunOutput:
        """Scan eligible repository text files for suspected secrets without returning raw secret values."""
        context.check_cancelled()
        deadline = time.monotonic() + float(context.limits.timeout_seconds)
        max_line_len = self._settings.static_scanner_max_line_length
        max_findings = context.limits.max_findings

        findings: list[ScannerFinding] = []
        warnings: list[str] = []

        files_analyzed = 0
        files_failed_read = 0
        encoding_replacements = 0
        lines_skipped_oversized = 0
        findings_truncated = False
        timed_out_early = False

        excluded_relevant = sum(context.excluded_relevant_by_type.values())
        if excluded_relevant > 0:
            warnings.append(
                f"Secret scan incomplete: {excluded_relevant} relevant file(s) were excluded "
                f"during ingestion ({dict(context.excluded_relevant_reasons)})."
            )

        for file_info in context.files:
            context.check_cancelled()
            if time.monotonic() >= deadline:
                timed_out_early = True
                warnings.append(
                    "Secret scan reached deadline before inspecting all eligible files."
                )
                break

            try:
                content, had_replacement = context.read_file_with_status(file_info.relative_path)
            except ScannerCancelledError:
                raise
            except FileReadLimitError as exc:
                files_failed_read += 1
                warnings.append(
                    redact_sensitive_text(
                        f"Secret scanner could not read '{file_info.relative_path}': {exc}"
                    )
                )
                continue

            files_analyzed += 1
            if had_replacement:
                encoding_replacements += 1

            for line_no, raw_line in enumerate(content.splitlines(), start=1):
                if line_no % 200 == 0:
                    context.check_cancelled()
                    if time.monotonic() >= deadline:
                        timed_out_early = True
                        warnings.append(
                            f"Secret scan reached deadline mid-file at '{file_info.relative_path}:{line_no}'."
                        )
                        break

                if len(raw_line) > max_line_len:
                    lines_skipped_oversized += 1
                    continue

                for finding in scan_line_for_secrets(
                    raw_line,
                    file_path=file_info.relative_path,
                    line_no=line_no,
                ):
                    if len(findings) >= max_findings:
                        findings_truncated = True
                        warnings.append(
                            f"Secret scanner findings truncated at configured cap ({max_findings})."
                        )
                        break
                    findings.append(finding)

                if findings_truncated:
                    break

            if findings_truncated or timed_out_early:
                break

        if encoding_replacements > 0:
            warnings.append(
                f"Secret scanner encountered non-UTF-8 byte replacement in {encoding_replacements} file(s)."
            )
        if lines_skipped_oversized > 0:
            warnings.append(
                f"Secret scanner skipped {lines_skipped_oversized} line(s) exceeding max line length ({max_line_len})."
            )

        unscanned_files = max(0, len(context.files) - files_analyzed) if (timed_out_early and not findings_truncated) else 0
        incomplete_checks = (
            excluded_relevant
            + files_failed_read
            + encoding_replacements
            + lines_skipped_oversized
            + unscanned_files
            + (1 if timed_out_early else 0)
            + (1 if findings_truncated else 0)
        )
        usable_analysis = not (incomplete_checks > 0 and files_analyzed == 0 and len(findings) == 0)

        coverage_details: dict[str, int] = {
            "eligible_files": len(context.files),
            "files_analyzed": files_analyzed,
            "files_failed_read": files_failed_read,
            "excluded_relevant_files": excluded_relevant,
            "encoding_replacements": encoding_replacements,
            "lines_skipped_oversized": lines_skipped_oversized,
            "unscanned_files_timeout": unscanned_files,
            "findings_truncated": 1 if findings_truncated else 0,
        }

        return ScannerRunOutput(
            findings=findings,
            warnings=list(dict.fromkeys(warnings)),
            incomplete_checks=incomplete_checks,
            usable_analysis=usable_analysis,
            coverage_details=coverage_details,
        )
