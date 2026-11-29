"""Internal dependency and registry verification models for PackageScanner."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Ecosystem(str, Enum):
    """Supported package ecosystems."""

    PYPI = "PyPI"
    NPM = "npm"
    UNKNOWN = "unknown"


class DependencySourceType(str, Enum):
    """Origin classification for a parsed dependency declaration."""

    PUBLIC_REGISTRY = "public_registry"
    DIRECT_URL = "direct_url"
    VCS = "vcs"
    LOCAL_PATH = "local_path"
    PRIVATE_INDEX = "private_index"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class ParsedDependency:
    """Normalized dependency declaration extracted statically from a manifest."""

    raw_name: str
    canonical_name: str
    ecosystem: Ecosystem
    file_path: str
    line: int
    requirement_text: str
    specifier_text: str = ""
    marker_text: str | None = None
    resolved_version: str | None = None
    source_type: DependencySourceType = DependencySourceType.PUBLIC_REGISTRY
    scope: str = "default"
    is_exact_pin: bool = False
    is_lockfile: bool = False


@dataclass
class ManifestParseOutcome:
    """Aggregated manifest parsing output across discovered repository manifests."""

    dependencies: list[ParsedDependency] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    unsupported_manifests: int = 0
    malformed_entries: int = 0
    unsafe_includes: int = 0
    unsupported_sources: int = 0
    truncated_dependencies: int = 0


class RegistryCheckStatus(str, Enum):
    """Explicit outcome of a PyPI / OSV registry verification check."""

    VERIFIED = "verified"
    NOT_FOUND_PACKAGE = "not_found_package"
    NOT_FOUND_RELEASE = "not_found_release"
    RATE_LIMITED = "rate_limited"
    NETWORK_ERROR = "network_error"
    INVALID_RESPONSE = "invalid_response"
    BUDGET_EXCEEDED = "budget_exceeded"


@dataclass(frozen=True)
class PyPIVerificationResult:
    """Result of verifying a package (and optional exact release) against PyPI."""

    canonical_name: str
    exact_version: str | None
    status: RegistryCheckStatus
    release_count: int = 0
    has_summary: bool = False


@dataclass
class OSVBatchOutcome:
    """Result of querying OSV batch + advisory hydration."""

    advisories_by_query_index: dict[int, list[dict[str, Any]]] = field(default_factory=dict)
    successful_queries: int = 0
    incomplete_queries: int = 0
    rate_limited: int = 0
    network_failures: int = 0
    invalid_responses: int = 0
    budget_exceeded: int = 0
    hydration_incomplete: int = 0
    warnings: list[str] = field(default_factory=list)
