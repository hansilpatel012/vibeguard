"""Production PackageScanner integrating manifest parsing, PyPI checks, typosquatting, and OSV."""

import asyncio
import time

import httpx

from app.core.config import Settings, get_settings
from app.core.logging import redact_sensitive_text
from app.schemas.common import FindingType, Severity
from app.schemas.finding import ScannerFinding
from app.schemas.scanner import ScannerId
from app.scanners.base import BaseScanner, ScannerRunOutput
from app.scanners.context import ScannerContext
from app.scanners.package.manifest_parser import parse_repository_manifests
from app.scanners.package.models import (
    DependencySourceType,
    Ecosystem,
    OSVBatchOutcome,
    ParsedDependency,
    PyPIVerificationResult,
    RegistryCheckStatus,
)
from app.scanners.package.osv_analyzer import build_osv_findings_for_dependency
from app.scanners.package.registry_client import PackageRegistryClient
from app.scanners.package.typo_detector import evaluate_typosquat_finding

_SEVERITY_SORT_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


class PackageScanner(BaseScanner):
    """Production Member 1 package supply-chain and vulnerability scanner."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._transport = transport

    @property
    def scanner_id(self) -> str:
        return ScannerId.PACKAGE_SCANNER.value

    @property
    def name(self) -> str:
        return "Package Supply Chain Scanner"

    @property
    def version(self) -> str:
        return "1.0.0"

    @property
    def supported_finding_types(self) -> tuple[FindingType, ...]:
        return (
            FindingType.FAKE_PACKAGE,
            FindingType.TYPOSQUAT,
            FindingType.KNOWN_VULN,
        )

    @property
    def is_mock(self) -> bool:
        return False

    @property
    def uses_mock_transport(self) -> bool:
        return self._transport is not None

    async def scan(self, context: ScannerContext) -> ScannerRunOutput:
        """Analyze repository dependency manifests for fake packages, typosquats, and CVEs."""
        context.check_cancelled()
        deadline = time.monotonic() + float(context.limits.timeout_seconds)

        parse_outcome = parse_repository_manifests(
            context,
            max_dependencies=self._settings.package_scanner_max_dependencies,
            max_include_depth=self._settings.package_scanner_max_include_depth,
        )
        warnings: list[str] = [redact_sensitive_text(w) for w in parse_outcome.warnings]
        context.check_cancelled()

        pypi_public = [
            dep
            for dep in parse_outcome.dependencies
            if dep.ecosystem == Ecosystem.PYPI and dep.source_type == DependencySourceType.PUBLIC_REGISTRY
        ]
        npm_public = [
            dep
            for dep in parse_outcome.dependencies
            if dep.ecosystem == Ecosystem.NPM and dep.source_type == DependencySourceType.PUBLIC_REGISTRY
        ]

        # Track unique PyPI existence/release queries
        pypi_keys: list[tuple[str, str | None]] = []
        seen_pypi_keys: set[tuple[str, str | None]] = set()
        for dep in pypi_public:
            key = (dep.canonical_name, dep.resolved_version)
            if key not in seen_pypi_keys:
                seen_pypi_keys.add(key)
                pypi_keys.append(key)

        pypi_results: dict[tuple[str, str | None], PyPIVerificationResult] = {}
        pypi_incomplete = 0
        pypi_verified = 0
        pypi_missing_packages = 0
        pypi_missing_releases = 0

        osv_outcome = OSVBatchOutcome()
        osv_key_to_deps: dict[tuple[str, str, str], list[ParsedDependency]] = {}
        osv_keys: list[tuple[str, str, str]] = []
        unresolved_versions = 0
        npm_registry_unverified = len(npm_public)

        async with PackageRegistryClient(
            self._settings,
            deadline_monotonic=deadline,
            transport=self._transport,
        ) as client:
            if pypi_keys:
                pypi_tasks = [
                    client.verify_pypi_package(canonical_name, exact_version)
                    for canonical_name, exact_version in pypi_keys
                ]
                gathered = await asyncio.gather(*pypi_tasks)
                context.check_cancelled()
                for key, res in zip(pypi_keys, gathered):
                    pypi_results[key] = res
                    if res.status == RegistryCheckStatus.VERIFIED:
                        pypi_verified += 1
                    elif res.status == RegistryCheckStatus.NOT_FOUND_PACKAGE:
                        pypi_missing_packages += 1
                    elif res.status == RegistryCheckStatus.NOT_FOUND_RELEASE:
                        pypi_missing_releases += 1
                    else:
                        pypi_incomplete += 1

            # Determine which resolved public dependencies should be queried in OSV
            for dep in pypi_public:
                pypi_res = pypi_results.get((dep.canonical_name, dep.resolved_version))
                if dep.resolved_version is None:
                    unresolved_versions += 1
                    continue
                if pypi_res is not None and pypi_res.status in (
                    RegistryCheckStatus.NOT_FOUND_PACKAGE,
                    RegistryCheckStatus.NOT_FOUND_RELEASE,
                ):
                    continue
                osv_key = (dep.ecosystem.value, dep.canonical_name, dep.resolved_version)
                if osv_key not in osv_key_to_deps:
                    osv_key_to_deps[osv_key] = []
                    osv_keys.append(osv_key)
                osv_key_to_deps[osv_key].append(dep)

            for dep in npm_public:
                if dep.resolved_version is None:
                    unresolved_versions += 1
                    continue
                osv_key = (dep.ecosystem.value, dep.canonical_name, dep.resolved_version)
                if osv_key not in osv_key_to_deps:
                    osv_key_to_deps[osv_key] = []
                    osv_keys.append(osv_key)
                osv_key_to_deps[osv_key].append(dep)

            if osv_keys:
                context.check_cancelled()
                osv_outcome = await client.query_osv_batch(osv_keys)
                context.check_cancelled()

        warnings.extend(redact_sensitive_text(w) for w in osv_outcome.warnings)

        if pypi_incomplete > 0:
            warnings.append(
                f"PyPI verification could not complete for {pypi_incomplete} unique package/version check(s) "
                "due to rate limits, network errors, invalid responses, or budget limits."
            )
        if unresolved_versions > 0:
            warnings.append(
                f"Skipped OSV vulnerability queries for {unresolved_versions} dependency declaration(s) "
                "without an exact pinned or lockfile-resolved version."
            )
        if npm_registry_unverified > 0:
            warnings.append(
                f"npm registry existence and typosquatting checks are unsupported and not implemented "
                f"for {npm_registry_unverified} npm dependency declaration(s); only pinned/lockfile "
                "npm versions are queried against OSV."
            )
        if osv_outcome.hydration_incomplete > 0:
            warnings.append(
                f"OSV full advisory hydration was incomplete for {osv_outcome.hydration_incomplete} "
                "advisory ID(s); severity may reflect provisional defaults."
            )

        findings: list[ScannerFinding] = []

        # 1. Fake / missing PyPI packages, nonexistent pinned releases, or typosquats
        # Emit at most one primary identity/lookalike finding per declaration to avoid double-scoring.
        for dep in pypi_public:
            pypi_res = pypi_results.get((dep.canonical_name, dep.resolved_version))
            typo_finding = evaluate_typosquat_finding(
                dep,
                pypi_result=pypi_res,
                threshold=self._settings.package_scanner_typosquat_threshold,
            )

            if pypi_res is not None and pypi_res.status == RegistryCheckStatus.NOT_FOUND_PACKAGE:
                if typo_finding is not None:
                    findings.append(typo_finding)
                else:
                    findings.append(
                        ScannerFinding(
                            type=FindingType.FAKE_PACKAGE,
                            severity=Severity.HIGH,
                            file=dep.file_path,
                            line=dep.line,
                            title=f"Unverified PyPI package '{dep.raw_name}' not found",
                            evidence=(
                                f"Canonical package '{dep.canonical_name}' (declared in "
                                f"'{dep.requirement_text}') returned HTTP 404 from PyPI. This may "
                                "indicate a nonexistent, slopsquatted, removed, or private package."
                            ),
                        )
                    )
            elif pypi_res is not None and pypi_res.status == RegistryCheckStatus.NOT_FOUND_RELEASE:
                extra_typo_note = (
                    f" Additional similarity note: {typo_finding.evidence}"
                    if typo_finding is not None
                    else ""
                )
                findings.append(
                    ScannerFinding(
                        type=FindingType.FAKE_PACKAGE,
                        severity=Severity.HIGH,
                        file=dep.file_path,
                        line=dep.line,
                        title=f"PyPI release '{dep.raw_name}=={dep.resolved_version}' not found",
                        evidence=(
                            f"Canonical package '{dep.canonical_name}' exists on PyPI "
                            f"({pypi_res.release_count} release(s)), but exact pinned version "
                            f"'{dep.resolved_version}' returned HTTP 404.{extra_typo_note}"
                        ),
                    )
                )
            elif typo_finding is not None:
                findings.append(typo_finding)

        # 2. Known OSV vulnerabilities mapped back to every declaration location
        for idx, osv_key in enumerate(osv_keys):
            vulns = osv_outcome.advisories_by_query_index.get(idx, [])
            if not vulns:
                continue
            for dep in osv_key_to_deps[osv_key]:
                findings.extend(build_osv_findings_for_dependency(dep, vulns))

        # Sort deterministically and enforce scanner max_findings cleanly
        findings.sort(
            key=lambda item: (
                item.file,
                item.line,
                _SEVERITY_SORT_RANK[item.severity],
                item.type.value,
                item.title,
                item.evidence,
            )
        )
        max_findings = context.limits.max_findings
        if len(findings) > max_findings:
            warnings.append(
                f"Package scanner findings truncated from {len(findings)} to configured limit {max_findings}."
            )
            findings = findings[:max_findings]

        incomplete_checks = (
            pypi_incomplete
            + osv_outcome.incomplete_queries
            + osv_outcome.hydration_incomplete
            + unresolved_versions
            + parse_outcome.unsupported_manifests
            + parse_outcome.malformed_entries
            + parse_outcome.unsafe_includes
            + parse_outcome.unsupported_sources
            + parse_outcome.truncated_dependencies
            + npm_registry_unverified
        )

        # Determine whether any usable analysis occurred.
        # An empty repository with 0 incomplete checks is usable (clean baseline).
        # If checks/manifests existed and all analysis failed or remained unparseable, mark unusable.
        usable_signal_count = (
            pypi_verified
            + pypi_missing_packages
            + pypi_missing_releases
            + osv_outcome.successful_queries
            + len(findings)
        )
        usable_analysis = not (incomplete_checks > 0 and usable_signal_count == 0)

        coverage_details: dict[str, int] = {
            "parsed_dependencies": len(parse_outcome.dependencies),
            "pypi_unique_queries": len(pypi_keys),
            "pypi_verified": pypi_verified,
            "pypi_missing_packages": pypi_missing_packages,
            "pypi_missing_releases": pypi_missing_releases,
            "pypi_incomplete": pypi_incomplete,
            "osv_unique_queries": len(osv_keys),
            "osv_successful_queries": osv_outcome.successful_queries,
            "osv_incomplete_queries": osv_outcome.incomplete_queries,
            "osv_hydration_incomplete": osv_outcome.hydration_incomplete,
            "unresolved_versions": unresolved_versions,
            "npm_registry_unverified": npm_registry_unverified,
            "unsupported_manifests": parse_outcome.unsupported_manifests,
            "malformed_entries": parse_outcome.malformed_entries,
            "unsafe_includes": parse_outcome.unsafe_includes,
            "unsupported_sources": parse_outcome.unsupported_sources,
            "truncated_dependencies": parse_outcome.truncated_dependencies,
        }

        # Deduplicate warning strings while preserving order
        deduped_warnings = list(dict.fromkeys(warnings))

        return ScannerRunOutput(
            findings=findings,
            warnings=deduped_warnings,
            incomplete_checks=incomplete_checks,
            usable_analysis=usable_analysis,
            coverage_details=coverage_details,
        )
