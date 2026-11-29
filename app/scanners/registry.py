"""Trusted scanner registry with duplicate, interface, mock, and availability controls."""

from collections.abc import Sequence
from dataclasses import dataclass

from app.core.config import Settings, get_settings
from app.schemas.common import FindingType
from app.schemas.scanner import ScannerId, ScannerMetadata
from app.scanners.base import ScannerProtocol
from app.scanners.exceptions import (
    DuplicateScannerError,
    InvalidScannerInterfaceError,
    MockScannerRejectedError,
    ScannerNotFoundError,
)

EXPECTED_SCANNER_IDS: tuple[ScannerId, ...] = (
    ScannerId.PACKAGE_SCANNER,
    ScannerId.SECRET_SCANNER,
    ScannerId.CODE_PATTERN_SCANNER,
    ScannerId.HIDDEN_THREAT_SCANNER,
)

EXPECTED_SCANNER_LABELS: dict[str, str] = {
    ScannerId.PACKAGE_SCANNER.value: "Package Scanner (Member 1)",
    ScannerId.SECRET_SCANNER.value: "Secret Scanner (Member 2)",
    ScannerId.CODE_PATTERN_SCANNER.value: "Code Pattern Scanner (Member 2)",
    ScannerId.HIDDEN_THREAT_SCANNER.value: "Hidden Threat & AI Config Scanner (Member 2)",
}


@dataclass(frozen=True)
class RegisteredScanner:
    """Registered scanner instance paired with immutable metadata and enabled state."""

    scanner: ScannerProtocol
    metadata: ScannerMetadata
    enabled: bool = True


@dataclass(frozen=True)
class ScannerExecutionPlan:
    """Resolved execution plan separating runnable, skipped, and unavailable scanners."""

    total_expected: int
    enabled_scanners: tuple[RegisteredScanner, ...]
    skipped_scanners: tuple[RegisteredScanner, ...]
    unavailable_scanner_ids: tuple[str, ...]


def _normalize_scanner_id(raw_id: ScannerId | str) -> str:
    if isinstance(raw_id, ScannerId):
        return raw_id.value
    if isinstance(raw_id, str) and raw_id.strip():
        return raw_id.strip()
    raise InvalidScannerInterfaceError("Scanner must define a non-empty scanner_id.")


class ScannerRegistry:
    """Central registry for trusted VibeGuard scanner modules."""

    def __init__(
        self,
        *,
        allow_mocks: bool = False,
        expected_scanner_ids: Sequence[ScannerId | str] = EXPECTED_SCANNER_IDS,
    ) -> None:
        self._allow_mocks = allow_mocks
        self._expected_ids = tuple(_normalize_scanner_id(item) for item in expected_scanner_ids)
        self._entries: dict[str, RegisteredScanner] = {}

    @property
    def allow_mocks(self) -> bool:
        """Return True only when this registry explicitly permits synthetic test adapters."""
        return self._allow_mocks

    @property
    def expected_scanner_ids(self) -> tuple[str, ...]:
        """Canonical scanner IDs expected for complete coverage."""
        return self._expected_ids

    def register(self, scanner: ScannerProtocol, *, enabled: bool = True) -> ScannerMetadata:
        """Validate and register a scanner adapter, preventing duplicates and unapproved mocks."""
        if not isinstance(scanner, ScannerProtocol) or not callable(getattr(scanner, "scan", None)):
            raise InvalidScannerInterfaceError(
                "Scanner object does not implement the required ScannerProtocol interface."
            )

        scanner_id = _normalize_scanner_id(scanner.scanner_id)
        name = getattr(scanner, "name", "")
        version = getattr(scanner, "version", "")
        if not isinstance(name, str) or not name.strip():
            raise InvalidScannerInterfaceError("Scanner must define a non-empty name.")
        if not isinstance(version, str) or not version.strip():
            raise InvalidScannerInterfaceError("Scanner must define a non-empty version.")

        raw_types = getattr(scanner, "supported_finding_types", None)
        if not raw_types:
            raise InvalidScannerInterfaceError(
                "Scanner must declare at least one supported FindingType."
            )
        try:
            supported_types = tuple(
                dict.fromkeys(
                    ft if isinstance(ft, FindingType) else FindingType(str(ft))
                    for ft in raw_types
                )
            )
        except ValueError as exc:
            raise InvalidScannerInterfaceError(
                "Scanner declared an unsupported FindingType."
            ) from exc

        is_mock = bool(getattr(scanner, "is_mock", False))
        if is_mock and not self._allow_mocks:
            raise MockScannerRejectedError(scanner_id)

        if scanner_id in self._entries:
            raise DuplicateScannerError(scanner_id)

        raw_timeout = getattr(scanner, "timeout_seconds", None)
        timeout_seconds = 30 if raw_timeout is None else int(raw_timeout)
        if timeout_seconds < 1:
            raise InvalidScannerInterfaceError("Scanner timeout_seconds must be >= 1.")

        metadata = ScannerMetadata(
            scanner_id=scanner_id,
            name=name.strip(),
            version=version.strip(),
            supported_finding_types=supported_types,
            timeout_seconds=timeout_seconds,
            is_mock=is_mock,
        )
        self._entries[scanner_id] = RegisteredScanner(
            scanner=scanner,
            metadata=metadata,
            enabled=enabled,
        )
        return metadata

    def get(self, scanner_id: ScannerId | str) -> RegisteredScanner:
        """Retrieve a registered scanner by ID."""
        key = _normalize_scanner_id(scanner_id)
        entry = self._entries.get(key)
        if entry is None:
            raise ScannerNotFoundError(key)
        return entry

    def is_available(self, scanner_id: ScannerId | str) -> bool:
        """Return True when a scanner ID is registered."""
        key = _normalize_scanner_id(scanner_id)
        return key in self._entries

    def enable(self, scanner_id: ScannerId | str) -> None:
        """Enable a registered scanner."""
        entry = self.get(scanner_id)
        self._entries[entry.metadata.scanner_id] = RegisteredScanner(
            scanner=entry.scanner,
            metadata=entry.metadata,
            enabled=True,
        )

    def disable(self, scanner_id: ScannerId | str) -> None:
        """Disable a registered scanner (reported as skipped during orchestration)."""
        entry = self.get(scanner_id)
        self._entries[entry.metadata.scanner_id] = RegisteredScanner(
            scanner=entry.scanner,
            metadata=entry.metadata,
            enabled=False,
        )

    def list_registered(self) -> list[ScannerMetadata]:
        """Return metadata for all registered scanners."""
        return [entry.metadata for entry in self._entries.values()]

    def build_execution_plan(self) -> ScannerExecutionPlan:
        """Build a deterministic execution plan including missing expected scanners."""
        ordered_ids: list[str] = list(self._expected_ids)
        for reg_id in self._entries:
            if reg_id not in ordered_ids:
                ordered_ids.append(reg_id)

        enabled: list[RegisteredScanner] = []
        skipped: list[RegisteredScanner] = []
        unavailable: list[str] = []

        for scanner_id in ordered_ids:
            entry = self._entries.get(scanner_id)
            if entry is None:
                unavailable.append(scanner_id)
            elif entry.enabled:
                enabled.append(entry)
            else:
                skipped.append(entry)

        return ScannerExecutionPlan(
            total_expected=len(self._expected_ids),
            enabled_scanners=tuple(enabled),
            skipped_scanners=tuple(skipped),
            unavailable_scanner_ids=tuple(unavailable),
        )


def create_default_production_registry(
    settings: Settings | None = None,
) -> ScannerRegistry:
    """Create the production scanner registry with all four reviewed Member 1 & Member 2 scanners.

    Mocks are strictly forbidden (`allow_mocks=False`).
    """
    from app.scanners.code_patterns import CodePatternScanner
    from app.scanners.hidden_threats import HiddenThreatScanner
    from app.scanners.package import PackageScanner
    from app.scanners.secrets import SecretScanner

    active_settings = settings or get_settings()
    registry = ScannerRegistry(allow_mocks=False)
    registry.register(PackageScanner(settings=active_settings))
    registry.register(SecretScanner(settings=active_settings))
    registry.register(CodePatternScanner(settings=active_settings))
    registry.register(HiddenThreatScanner(settings=active_settings))
    return registry
