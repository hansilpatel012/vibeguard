"""Controlled ScannerContext bridging Phase 3 IngestionSession to scanner modules."""

import threading

from app.ingestion.service import IngestionSession
from app.schemas.repository import DiscoveredFile, FileClassification, GitHubRepoMetadata
from app.schemas.scanner import ScannerExecutionLimits
from app.scanners.exceptions import ScannerCancelledError


class ScannerContext:
    """Read-only, security-bounded context provided to each scanner execution.

    Exposes repository metadata, relative paths, file classifications, execution limits,
    and controlled UTF-8 file reading while keeping local workspace paths internal.
    """

    def __init__(
        self,
        session: IngestionSession,
        *,
        limits: ScannerExecutionLimits,
        scanner_cancel_event: threading.Event | None = None,
        pipeline_cancel_event: threading.Event | None = None,
    ) -> None:
        self._session = session
        self._limits = limits
        self._scanner_cancel_event = scanner_cancel_event or threading.Event()
        self._pipeline_cancel_event = pipeline_cancel_event or threading.Event()
        self._files = tuple(session.manifest.files)
        self._eligible_paths = frozenset(item.relative_path for item in self._files)
        self._dependency_manifests = tuple(session.manifest.dependency_manifests)
        self._ai_config_files = tuple(session.manifest.ai_config_files)

    def __repr__(self) -> str:
        return (
            f"ScannerContext(repo={self.metadata.full_name!r}, "
            f"commit_sha={self.commit_sha[:12]!r}, "
            f"eligible_files={len(self._files)})"
        )

    @property
    def metadata(self) -> GitHubRepoMetadata:
        """Public repository metadata resolved during Phase 3 ingestion."""
        return self._session.manifest.metadata

    @property
    def commit_sha(self) -> str:
        """Pinned 40-character commit SHA of the ingested repository snapshot."""
        return self._session.manifest.commit_sha

    @property
    def files(self) -> tuple[DiscoveredFile, ...]:
        """Eligible discovered repository files (relative POSIX paths only)."""
        return self._files

    @property
    def eligible_paths(self) -> frozenset[str]:
        """Set of eligible repository-relative POSIX paths."""
        return self._eligible_paths

    @property
    def dependency_manifests(self) -> tuple[str, ...]:
        """Relative paths of discovered dependency manifest and lockfiles."""
        return self._dependency_manifests

    @property
    def ai_config_files(self) -> tuple[str, ...]:
        """Relative paths of discovered AI configuration and instruction files."""
        return self._ai_config_files

    @property
    def limits(self) -> ScannerExecutionLimits:
        """Configured execution timeout, finding cap, and max file size limits."""
        return self._limits

    @property
    def excluded_relevant_by_type(self) -> dict[str, int]:
        """Counts of relevant repository files excluded by ingestion limits, keyed by classification."""
        return dict(self._session.manifest.excluded_relevant_by_type)

    @property
    def excluded_relevant_reasons(self) -> dict[str, int]:
        """Counts of relevant repository files excluded by ingestion limits, keyed by reason."""
        return dict(self._session.manifest.excluded_relevant_reasons)

    @property
    def unsupported_source_file_count(self) -> int:
        """Count of source files in languages unsupported by Phase 6B AST/heuristic rules."""
        return self._session.manifest.unsupported_source_file_count

    @property
    def unsupported_source_extensions(self) -> dict[str, int]:
        """Counts of unsupported source file extensions discovered during ingestion."""
        return dict(self._session.manifest.unsupported_source_extensions)

    def is_cancelled(self) -> bool:
        """Return True if this scanner or the overall pipeline has been cancelled."""
        return (
            self._scanner_cancel_event.is_set()
            or self._pipeline_cancel_event.is_set()
        )

    def check_cancelled(self) -> None:
        """Raise ScannerCancelledError cooperatively if cancellation was signaled."""
        if self.is_cancelled():
            raise ScannerCancelledError("Scanner execution cancelled due to timeout or shutdown.")

    def files_by_classification(
        self, *classifications: FileClassification
    ) -> tuple[DiscoveredFile, ...]:
        """Filter eligible files by one or more FileClassification categories."""
        if not classifications:
            return self._files
        allowed = set(classifications)
        return tuple(item for item in self._files if item.classification in allowed)

    def read_file(self, relative_path: str) -> str:
        """Safely read an eligible repository file as UTF-8 text."""
        self.check_cancelled()
        return self._session.read_file(relative_path)

    def read_file_with_status(self, relative_path: str) -> tuple[str, bool]:
        """Safely read an eligible repository file and report encoding replacement status."""
        self.check_cancelled()
        return self._session.read_file_with_status(relative_path)
