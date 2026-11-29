"""Finding validation, path normalization, redaction, ephemeral deduplication, and sorting."""

from collections.abc import Iterable
from dataclasses import dataclass, field
import hashlib
import hmac
import os
from typing import Any

from pydantic import ValidationError

from app.core.logging import redact_sensitive_text
from app.schemas.common import FindingType, Severity
from app.schemas.finding import ScannerFinding
from app.schemas.scan import SeveritySummary
from app.schemas.scanner import AggregatedFinding, AggregationSummary

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


def normalize_and_validate_finding_path(
    raw_path: str,
    eligible_paths: frozenset[str],
) -> str:
    """Normalize a relative finding path and verify it belongs to the eligible manifest."""
    if not isinstance(raw_path, str):
        raise ValueError("Finding file path must be a string.")

    cleaned = raw_path.strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]

    if (
        not cleaned
        or cleaned.startswith("/")
        or "\\" in cleaned
        or ":" in cleaned
        or "\x00" in cleaned
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned)
    ):
        raise ValueError("Finding file path contains unsafe characters or absolute prefix.")

    segments = cleaned.split("/")
    for seg in segments:
        if not seg or seg in {".", ".."} or seg.endswith(".") or seg.endswith(" "):
            raise ValueError("Finding file path contains unsafe path segments.")

    normalized = "/".join(segments)
    if normalized not in eligible_paths:
        raise ValueError("Finding file path is outside the eligible repository manifest.")

    return normalized


@dataclass
class _MutableAggregatedFinding:
    type: FindingType
    severity: Severity
    file: str
    line: int
    title: str
    redacted_evidence: str
    scanner_ids: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class ScannerBatchAggregationOutcome:
    """Per-scanner consumption counters returned to the orchestrator."""

    valid_count: int
    rejected_count: int
    truncated: bool
    warnings: list[str]


class FindingAggregator:
    """Aggregates, validates, redacts, deduplicates, and sorts scanner findings in memory."""

    def __init__(
        self,
        *,
        eligible_paths: frozenset[str],
        max_total_findings: int = 2000,
    ) -> None:
        self._eligible_paths = eligible_paths
        self._max_total_findings = max_total_findings
        # Ephemeral per-run secret key; never logged, serialized, or persisted.
        self._ephemeral_key = os.urandom(32)
        self._dedup_map: dict[tuple[str, str, int, str, str], _MutableAggregatedFinding] = {}
        self.total_valid_findings: int = 0
        self.total_rejected_findings: int = 0
        self.duplicates_removed: int = 0
        self.truncated_findings: int = 0
        self.warnings: list[str] = []
        self._global_truncation_warned: bool = False

    def ingest_raw_findings(
        self,
        *,
        scanner_id: str,
        supported_types: frozenset[FindingType] | tuple[FindingType, ...],
        raw_items: Iterable[Any],
        max_per_scanner: int,
    ) -> ScannerBatchAggregationOutcome:
        """Consume findings incrementally, enforcing limits, contract validation, and dedup."""
        supported_set = frozenset(supported_types)
        valid_count = 0
        rejected_count = 0
        truncated = False
        batch_warnings: list[str] = []
        schema_warned = False
        type_warned = False
        path_warned = False

        for raw_item in raw_items:
            if valid_count >= max_per_scanner:
                truncated = True
                warn = (
                    f"Scanner '{scanner_id}' exceeded per-scanner cap ({max_per_scanner}); "
                    "additional findings were truncated."
                )
                batch_warnings.append(warn)
                self.warnings.append(warn)
                break

            try:
                if isinstance(raw_item, ScannerFinding):
                    finding = ScannerFinding.model_validate(raw_item.model_dump())
                elif isinstance(raw_item, dict):
                    finding = ScannerFinding.model_validate(raw_item)
                else:
                    raise TypeError("Unsupported finding item type.")
            except (ValidationError, TypeError, ValueError):
                # Never expose raw ValidationError input values that may contain secrets.
                rejected_count += 1
                self.total_rejected_findings += 1
                if not schema_warned:
                    warn = (
                        f"Rejected malformed finding(s) from '{scanner_id}' "
                        "(failed ScannerFinding schema validation)."
                    )
                    batch_warnings.append(warn)
                    self.warnings.append(warn)
                    schema_warned = True
                continue

            if finding.type not in supported_set:
                rejected_count += 1
                self.total_rejected_findings += 1
                if not type_warned:
                    warn = (
                        f"Rejected unsupported finding type(s) emitted by '{scanner_id}'."
                    )
                    batch_warnings.append(warn)
                    self.warnings.append(warn)
                    type_warned = True
                continue

            try:
                normalized_path = normalize_and_validate_finding_path(
                    finding.file,
                    self._eligible_paths,
                )
            except ValueError:
                rejected_count += 1
                self.total_rejected_findings += 1
                if not path_warned:
                    warn = (
                        f"Rejected finding path(s) from '{scanner_id}' outside repository manifest."
                    )
                    batch_warnings.append(warn)
                    self.warnings.append(warn)
                    path_warned = True
                continue

            valid_count += 1
            self.total_valid_findings += 1

            evidence_digest = hmac.new(
                self._ephemeral_key,
                finding.evidence.encode("utf-8", errors="replace"),
                hashlib.sha256,
            ).hexdigest()

            dedup_key = (
                finding.type.value,
                normalized_path,
                finding.line,
                finding.title.lower(),
                evidence_digest,
            )

            existing = self._dedup_map.get(dedup_key)
            if existing is not None:
                self.duplicates_removed += 1
                existing.scanner_ids.add(scanner_id)
                if _SEVERITY_RANK[finding.severity] < _SEVERITY_RANK[existing.severity]:
                    existing.severity = finding.severity
                continue

            if len(self._dedup_map) >= self._max_total_findings:
                self.truncated_findings += 1
                if not self._global_truncation_warned:
                    warn = (
                        f"Total unique findings exceeded pipeline cap ({self._max_total_findings}); "
                        "remaining findings were truncated."
                    )
                    batch_warnings.append(warn)
                    self.warnings.append(warn)
                    self._global_truncation_warned = True
                continue

            self._dedup_map[dedup_key] = _MutableAggregatedFinding(
                type=finding.type,
                severity=finding.severity,
                file=redact_sensitive_text(normalized_path),
                line=finding.line,
                title=redact_sensitive_text(finding.title),
                redacted_evidence=redact_sensitive_text(finding.evidence),
                scanner_ids={scanner_id},
            )

        return ScannerBatchAggregationOutcome(
            valid_count=valid_count,
            rejected_count=rejected_count,
            truncated=truncated,
            warnings=batch_warnings,
        )

    def build_summary(self) -> AggregationSummary:
        """Sort unique findings deterministically and compute severity/category totals."""
        ordered_items = sorted(
            self._dedup_map.values(),
            key=lambda item: (
                _SEVERITY_RANK[item.severity],
                item.file,
                item.line,
                item.type.value,
                item.title.lower(),
            ),
        )

        findings: list[AggregatedFinding] = []
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        category_counts: dict[FindingType, int] = {}

        for item in ordered_items:
            findings.append(
                AggregatedFinding(
                    type=item.type,
                    severity=item.severity,
                    file=item.file,
                    line=item.line,
                    title=item.title,
                    redacted_evidence=item.redacted_evidence,
                    scanner_ids=tuple(sorted(item.scanner_ids)),
                )
            )
            severity_counts[item.severity.value] += 1
            category_counts[item.type] = category_counts.get(item.type, 0) + 1

        return AggregationSummary(
            findings=findings,
            total_valid_findings=self.total_valid_findings,
            total_rejected_findings=self.total_rejected_findings,
            duplicates_removed=self.duplicates_removed,
            truncated_findings=self.truncated_findings,
            severity_counts=SeveritySummary(**severity_counts),
            category_counts=category_counts,
            warnings=list(self.warnings),
        )
