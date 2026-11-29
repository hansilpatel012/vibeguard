"""Production HiddenThreatScanner unifying Unicode threat and AI config analysis."""

from pathlib import Path
import time

from app.core.config import Settings, get_settings
from app.core.logging import redact_sensitive_text
from app.ingestion.exceptions import FileReadLimitError
from app.schemas.common import FindingType
from app.schemas.finding import ScannerFinding
from app.schemas.repository import FileClassification
from app.schemas.scanner import ScannerId
from app.scanners.base import ScannerRunOutput, SyncScannerAdapter
from app.scanners.context import ScannerContext
from app.scanners.exceptions import ScannerCancelledError
from app.scanners.hidden_threats.ai_config_analyzer import analyze_ai_config_text
from app.scanners.hidden_threats.unicode_analyzer import analyze_unicode_line


class HiddenThreatScanner(SyncScannerAdapter):
    """Production Member 2 scanner for deceptive Unicode and malicious AI instructions."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    @property
    def scanner_id(self) -> str:
        return ScannerId.HIDDEN_THREAT_SCANNER.value

    @property
    def name(self) -> str:
        return "Hidden Threat & AI Config Scanner"

    @property
    def version(self) -> str:
        return "1.0.0"

    @property
    def supported_finding_types(self) -> tuple[FindingType, ...]:
        return (FindingType.HIDDEN_CHAR, FindingType.AI_CONFIG)

    @property
    def is_mock(self) -> bool:
        return False

    def _is_ai_config_target(self, relative_path: str, classification: FileClassification, custom_names: set[str]) -> bool:
        if classification == FileClassification.AI_CONFIG:
            return True
        if custom_names and Path(relative_path).name.lower() in custom_names:
            return True
        return False

    def scan_sync(self, context: ScannerContext) -> ScannerRunOutput:
        """Scan eligible repository files for Unicode threats and untrusted AI config directives."""
        context.check_cancelled()
        deadline = time.monotonic() + float(context.limits.timeout_seconds)
        max_line_len = self._settings.static_scanner_max_line_length
        multiline_window = self._settings.static_scanner_ai_multiline_window
        max_findings = context.limits.max_findings
        custom_ai_names = {n.strip().lower() for n in self._settings.custom_ai_config_names if n.strip()}

        findings: list[ScannerFinding] = []
        warnings: list[str] = []

        files_analyzed = 0
        ai_files_analyzed = 0
        files_failed_read = 0
        encoding_replacements = 0
        lines_skipped_oversized = 0
        findings_truncated = False
        timed_out_early = False

        excluded_relevant = sum(context.excluded_relevant_by_type.values())
        if excluded_relevant > 0:
            warnings.append(
                f"Hidden threat scan incomplete: {excluded_relevant} relevant file(s) were excluded "
                f"during ingestion ({dict(context.excluded_relevant_reasons)})."
            )

        for file_info in context.files:
            context.check_cancelled()
            if time.monotonic() >= deadline:
                timed_out_early = True
                warnings.append(
                    "Hidden threat scan reached deadline before inspecting all eligible files."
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
                        f"Hidden threat scanner could not read '{file_info.relative_path}': {exc}"
                    )
                )
                continue

            files_analyzed += 1
            if had_replacement:
                encoding_replacements += 1

            # 1. Context-aware Unicode inspection on all eligible files
            for line_no, raw_line in enumerate(content.splitlines(), start=1):
                if line_no % 200 == 0:
                    context.check_cancelled()
                    if time.monotonic() >= deadline:
                        timed_out_early = True
                        warnings.append(
                            f"Hidden threat scan reached deadline mid-file at '{file_info.relative_path}:{line_no}'."
                        )
                        break

                if len(raw_line) > max_line_len:
                    lines_skipped_oversized += 1
                    continue

                unicode_finding = analyze_unicode_line(
                    raw_line,
                    file_path=file_info.relative_path,
                    line_no=line_no,
                    classification=file_info.classification,
                )
                if unicode_finding is not None:
                    if len(findings) >= max_findings:
                        findings_truncated = True
                        warnings.append(
                            f"Hidden threat scanner findings truncated at configured cap ({max_findings})."
                        )
                        break
                    findings.append(unicode_finding)

            if findings_truncated or timed_out_early:
                break

            # 2. Untrusted AI configuration directive analysis
            if self._is_ai_config_target(file_info.relative_path, file_info.classification, custom_ai_names):
                ai_files_analyzed += 1
                ai_findings, ai_lines_skipped = analyze_ai_config_text(
                    content,
                    file_path=file_info.relative_path,
                    multiline_window=multiline_window,
                    max_line_length=max_line_len,
                )
                lines_skipped_oversized += ai_lines_skipped
                for finding in ai_findings:
                    if len(findings) >= max_findings:
                        findings_truncated = True
                        warnings.append(
                            f"Hidden threat scanner findings truncated at configured cap ({max_findings})."
                        )
                        break
                    findings.append(finding)

            if findings_truncated:
                break

        if encoding_replacements > 0:
            warnings.append(
                f"Hidden threat scanner encountered non-UTF-8 byte replacement in {encoding_replacements} file(s)."
            )
        if lines_skipped_oversized > 0:
            warnings.append(
                f"Hidden threat scanner skipped {lines_skipped_oversized} oversized line check(s) exceeding {max_line_len} chars."
            )

        unscanned_timeout = (
            max(0, len(context.files) - files_analyzed)
            if (timed_out_early and not findings_truncated)
            else 0
        )
        incomplete_checks = (
            excluded_relevant
            + files_failed_read
            + encoding_replacements
            + lines_skipped_oversized
            + unscanned_timeout
            + (1 if timed_out_early else 0)
            + (1 if findings_truncated else 0)
        )
        usable_analysis = not (incomplete_checks > 0 and files_analyzed == 0 and len(findings) == 0)

        coverage_details: dict[str, int] = {
            "eligible_files": len(context.files),
            "files_analyzed": files_analyzed,
            "ai_config_files_analyzed": ai_files_analyzed,
            "excluded_relevant_files": excluded_relevant,
            "files_failed_read": files_failed_read,
            "encoding_replacements": encoding_replacements,
            "lines_skipped_oversized": lines_skipped_oversized,
            "unscanned_files_timeout": unscanned_timeout,
            "findings_truncated": 1 if findings_truncated else 0,
        }

        return ScannerRunOutput(
            findings=findings,
            warnings=list(dict.fromkeys(warnings)),
            incomplete_checks=incomplete_checks,
            usable_analysis=usable_analysis,
            coverage_details=coverage_details,
        )
