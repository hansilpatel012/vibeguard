"""Production CodePatternScanner integrating Python AST analysis and JS/TS heuristics."""

import time

from app.core.config import Settings, get_settings
from app.core.logging import redact_sensitive_text
from app.ingestion.exceptions import FileReadLimitError
from app.schemas.common import FindingType
from app.schemas.finding import ScannerFinding
from app.schemas.repository import FileClassification
from app.schemas.scanner import ScannerId
from app.scanners.base import ScannerRunOutput, SyncScannerAdapter
from app.scanners.code_patterns.js_ts_rules import analyze_js_ts_heuristic
from app.scanners.code_patterns.python_ast import analyze_python_ast
from app.scanners.context import ScannerContext
from app.scanners.exceptions import ScannerCancelledError


class CodePatternScanner(SyncScannerAdapter):
    """Production Member 2 scanner analyzing insecure coding patterns across Python and JS/TS."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    @property
    def scanner_id(self) -> str:
        return ScannerId.CODE_PATTERN_SCANNER.value

    @property
    def name(self) -> str:
        return "Code Pattern & AST Security Scanner"

    @property
    def version(self) -> str:
        return "1.0.0"

    @property
    def supported_finding_types(self) -> tuple[FindingType, ...]:
        return (FindingType.INSECURE_PATTERN,)

    @property
    def is_mock(self) -> bool:
        return False

    def scan_sync(self, context: ScannerContext) -> ScannerRunOutput:
        """Analyze supported Python and JS/TS source files without executing repository code."""
        context.check_cancelled()
        deadline = time.monotonic() + float(context.limits.timeout_seconds)
        max_findings = context.limits.max_findings
        max_ast_nodes = self._settings.static_scanner_max_ast_nodes
        max_ast_depth = self._settings.static_scanner_max_ast_depth

        target_files = context.files_by_classification(
            FileClassification.PYTHON,
            FileClassification.JAVASCRIPT,
            FileClassification.TYPESCRIPT,
        )

        findings: list[ScannerFinding] = []
        warnings: list[str] = []

        python_files_analyzed = 0
        js_ts_files_analyzed = 0
        files_failed_read = 0
        encoding_replacements = 0
        syntax_failures = 0
        ast_limit_exceeded = 0
        ambiguous_js_ts_files = 0
        checksum_hashes_skipped = 0
        findings_truncated = False
        timed_out_early = False

        excluded_source = sum(
            context.excluded_relevant_by_type.get(cls_key, 0)
            for cls_key in (
                FileClassification.PYTHON.value,
                FileClassification.JAVASCRIPT.value,
                FileClassification.TYPESCRIPT.value,
            )
        )
        unsupported_source_files = context.unsupported_source_file_count

        if excluded_source > 0:
            warnings.append(
                f"Code pattern scan incomplete: {excluded_source} Python/JS/TS source file(s) "
                "were excluded during ingestion due to size, symlink, binary, or read limits."
            )
        if unsupported_source_files > 0:
            ext_summary = ", ".join(
                f"{ext} ({count})" for ext, count in sorted(context.unsupported_source_extensions.items())
            )
            warnings.append(
                f"Code pattern scanner does not support {unsupported_source_files} source file(s) in "
                f"other languages [{ext_summary}]; coverage is partial."
            )

        for file_info in target_files:
            context.check_cancelled()
            if time.monotonic() >= deadline:
                timed_out_early = True
                warnings.append(
                    "Code pattern scan reached deadline before analyzing all supported source files."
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
                        f"Code pattern scanner could not read '{file_info.relative_path}': {exc}"
                    )
                )
                continue

            if had_replacement:
                encoding_replacements += 1

            file_findings: list[ScannerFinding] = []
            if file_info.classification == FileClassification.PYTHON:
                py_res = analyze_python_ast(
                    content,
                    file_path=file_info.relative_path,
                    context=context,
                    max_ast_nodes=max_ast_nodes,
                    max_ast_depth=max_ast_depth,
                )
                checksum_hashes_skipped += py_res.checksum_hashes_skipped
                if py_res.syntax_error:
                    syntax_failures += 1
                    warnings.append(
                        f"Python AST syntax parse failed for '{file_info.relative_path}'; file skipped."
                    )
                    continue
                if py_res.ast_limit_exceeded:
                    ast_limit_exceeded += 1
                    warnings.append(
                        f"Python AST complexity limit ({max_ast_nodes} nodes / depth {max_ast_depth}) "
                        f"exceeded for '{file_info.relative_path}'; analysis incomplete."
                    )
                    continue
                python_files_analyzed += 1
                file_findings = py_res.findings
            else:
                js_res = analyze_js_ts_heuristic(
                    content,
                    file_path=file_info.relative_path,
                    context=context,
                )
                js_ts_files_analyzed += 1
                if js_res.ambiguous_syntax:
                    ambiguous_js_ts_files += 1
                    warnings.append(
                        f"JS/TS heuristic lexer encountered unclosed or ambiguous syntax in '{file_info.relative_path}'."
                    )
                file_findings = js_res.findings

            for finding in file_findings:
                if len(findings) >= max_findings:
                    findings_truncated = True
                    warnings.append(
                        f"Code pattern scanner findings truncated at configured cap ({max_findings})."
                    )
                    break
                findings.append(finding)

            if findings_truncated:
                break

        if js_ts_files_analyzed > 0:
            warnings.append(
                f"Analyzed {js_ts_files_analyzed} JS/TS file(s) with bounded lexical heuristics "
                "(full JS/TS AST and inter-procedural taint analysis are not implemented)."
            )
        if encoding_replacements > 0:
            warnings.append(
                f"Code pattern scanner encountered non-UTF-8 byte replacement in {encoding_replacements} file(s)."
            )

        analyzed_total = python_files_analyzed + js_ts_files_analyzed
        processed_count = (
            analyzed_total + files_failed_read + syntax_failures + ast_limit_exceeded
        )
        unscanned_timeout = (
            max(0, len(target_files) - processed_count)
            if (timed_out_early and not findings_truncated)
            else 0
        )

        incomplete_checks = (
            excluded_source
            + unsupported_source_files
            + files_failed_read
            + encoding_replacements
            + syntax_failures
            + ast_limit_exceeded
            + ambiguous_js_ts_files
            + unscanned_timeout
            + (1 if timed_out_early else 0)
            + (1 if findings_truncated else 0)
        )

        # Distinguish 0 applicable source files (usable=True, incomplete=0) from repo where source files
        # exist only in unsupported/failed/excluded categories (usable=False)
        usable_analysis = not (incomplete_checks > 0 and analyzed_total == 0 and len(findings) == 0)

        coverage_details: dict[str, int] = {
            "supported_source_files": len(target_files),
            "python_files_analyzed": python_files_analyzed,
            "js_ts_files_analyzed": js_ts_files_analyzed,
            "unsupported_source_files": unsupported_source_files,
            "excluded_source_files": excluded_source,
            "files_failed_read": files_failed_read,
            "encoding_replacements": encoding_replacements,
            "syntax_failures": syntax_failures,
            "ast_limit_exceeded": ast_limit_exceeded,
            "ambiguous_js_ts_files": ambiguous_js_ts_files,
            "checksum_hashes_skipped": checksum_hashes_skipped,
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
