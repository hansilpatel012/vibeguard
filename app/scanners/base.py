"""Shared scanner protocol, abstract base class, and synchronous adapter."""

from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from app.schemas.common import FindingType
from app.schemas.finding import ScannerFinding
from app.schemas.scanner import ScannerId

# Forward-referenced cleanly at runtime; context imported for type annotations
from app.scanners.context import ScannerContext


@dataclass
class ScannerRunOutput:
    """Optional structured return container allowing scanners to report incomplete checks."""

    findings: Iterable[ScannerFinding | dict[str, Any]]
    warnings: list[str] = field(default_factory=list)
    incomplete_checks: int = 0
    usable_analysis: bool = True
    coverage_details: dict[str, int] | None = None


ScannerReturn = Iterable[ScannerFinding | dict[str, Any]] | ScannerRunOutput


@runtime_checkable
class ScannerProtocol(Protocol):
    """Structural interface every VibeGuard scanner module must satisfy."""

    scanner_id: ScannerId | str
    name: str
    version: str
    supported_finding_types: frozenset[FindingType] | tuple[FindingType, ...] | set[FindingType]
    timeout_seconds: int | None
    is_mock: bool

    async def scan(
        self, context: ScannerContext
    ) -> ScannerReturn:
        """Execute static analysis against ScannerContext and yield findings."""
        ...


class BaseScanner(ABC):
    """Abstract base class for asynchronous VibeGuard scanners."""

    scanner_id: ScannerId | str
    name: str
    version: str
    supported_finding_types: frozenset[FindingType]
    timeout_seconds: int | None = None
    is_mock: bool = False

    @abstractmethod
    async def scan(
        self, context: ScannerContext
    ) -> ScannerReturn:
        """Run static analysis and return or yield ScannerFinding items."""


class SyncScannerAdapter(BaseScanner):
    """Base adapter for synchronous Member 1/2 scanner implementations.

    Note: The orchestrator executes `scan_sync` in a worker thread with cooperative
    cancellation (`context.is_cancelled()`). Python threads cannot be forcibly killed
    on timeout, so synchronous scanners must check `context.is_cancelled()` between files.
    """

    @abstractmethod
    def scan_sync(
        self, context: ScannerContext
    ) -> ScannerReturn:
        """Run synchronous static analysis against ScannerContext."""

    async def scan(
        self, context: ScannerContext
    ) -> ScannerReturn:
        """Satisfy BaseScanner interface; orchestrator dispatches scan_sync in executor."""
        return self.scan_sync(context)
