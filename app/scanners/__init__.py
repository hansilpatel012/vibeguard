"""Scanner interfaces, registry, aggregation, and orchestration framework (Phase 4)."""

from app.scanners.aggregator import (
    FindingAggregator,
    ScannerBatchAggregationOutcome,
    normalize_and_validate_finding_path,
)
from app.scanners.base import BaseScanner, ScannerProtocol, ScannerRunOutput, SyncScannerAdapter
from app.scanners.context import ScannerContext
from app.scanners.code_patterns import CodePatternScanner
from app.scanners.exceptions import (
    DuplicateScannerError,
    InvalidScannerInterfaceError,
    MockScannerRejectedError,
    OrchestrationDeadlineError,
    ScannerCancelledError,
    ScannerError,
    ScannerNotFoundError,
)
from app.scanners.hidden_threats import HiddenThreatScanner
from app.scanners.orchestrator import ScannerOrchestrator
from app.scanners.package import PackageScanner
from app.scanners.registry import (
    EXPECTED_SCANNER_IDS,
    EXPECTED_SCANNER_LABELS,
    RegisteredScanner,
    ScannerExecutionPlan,
    ScannerRegistry,
    create_default_production_registry,
)
from app.scanners.secrets import SecretScanner

__all__ = [
    "BaseScanner",
    "CodePatternScanner",
    "DuplicateScannerError",
    "EXPECTED_SCANNER_IDS",
    "EXPECTED_SCANNER_LABELS",
    "FindingAggregator",
    "HiddenThreatScanner",
    "InvalidScannerInterfaceError",
    "MockScannerRejectedError",
    "OrchestrationDeadlineError",
    "PackageScanner",
    "RegisteredScanner",
    "ScannerBatchAggregationOutcome",
    "ScannerCancelledError",
    "ScannerContext",
    "ScannerError",
    "ScannerExecutionPlan",
    "ScannerNotFoundError",
    "ScannerOrchestrator",
    "ScannerProtocol",
    "ScannerRegistry",
    "ScannerRunOutput",
    "SecretScanner",
    "SyncScannerAdapter",
    "create_default_production_registry",
    "normalize_and_validate_finding_path",
]
