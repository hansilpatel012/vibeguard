"""Null-safe OSV severity extraction, alias deduplication, and finding conversion."""

from dataclasses import dataclass
from typing import Any

from cvss import CVSS3, CVSS3Error, CVSS4, CVSS4Error
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from app.schemas.common import FindingType, Severity
from app.schemas.finding import ScannerFinding
from app.scanners.package.models import Ecosystem, ParsedDependency

_DB_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "moderate": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.LOW,
    "info": Severity.LOW,
}


def is_withdrawn_advisory(vulnerability: dict[str, Any]) -> bool:
    """Return True when an OSV advisory carries a non-empty withdrawn timestamp/marker."""
    withdrawn = vulnerability.get("withdrawn")
    if isinstance(withdrawn, str):
        return bool(withdrawn.strip())
    return bool(withdrawn)


def _cvss_score_to_severity(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def get_osv_severity(vulnerability: dict[str, Any]) -> tuple[Severity, str]:
    """
    Extract normalized Severity from an OSV advisory cleanly and safely.

    Checks ``database_specific.severity`` first, then CVSS v4 / v3 vectors via the
    ``cvss`` library, and falls back to provisional ``Severity.MEDIUM`` when absent.
    """
    raw_db_specific = vulnerability.get("database_specific")
    if isinstance(raw_db_specific, dict):
        raw_db_sev = raw_db_specific.get("severity")
        if isinstance(raw_db_sev, str):
            mapped = _DB_SEVERITY_MAP.get(raw_db_sev.strip().lower())
            if mapped is not None:
                return mapped, f"database_specific.severity='{raw_db_sev.strip()}'"

    raw_severities = vulnerability.get("severity")
    if isinstance(raw_severities, list):
        # Prefer CVSS_V4 over CVSS_V3 when multiple vectors exist
        ordered_types = ("CVSS_V4", "CVSS_V3")
        for target_type in ordered_types:
            for item in raw_severities:
                if not isinstance(item, dict):
                    continue
                if item.get("type") != target_type:
                    continue
                vector = item.get("score")
                if not isinstance(vector, str) or not vector.strip():
                    continue
                vector = vector.strip()
                try:
                    if target_type == "CVSS_V4":
                        parsed = CVSS4(vector)
                    else:
                        parsed = CVSS3(vector)
                    base_score = float(parsed.base_score)
                    return _cvss_score_to_severity(base_score), f"{target_type} base_score={base_score:.1f}"
                except (CVSS3Error, CVSS4Error, ValueError, TypeError, IndexError, KeyError, AttributeError):
                    continue

    return Severity.MEDIUM, "provisional default (no parseable CVSS or database_specific severity)"


def _confirmed_advisory_ids(vulnerability: dict[str, Any]) -> list[str]:
    ids: list[str] = []
    primary = vulnerability.get("id")
    if isinstance(primary, str) and primary.strip():
        ids.append(primary.strip())
    raw_aliases = vulnerability.get("aliases")
    if isinstance(raw_aliases, list):
        for alias in raw_aliases:
            if isinstance(alias, str) and alias.strip() and alias.strip() not in ids:
                ids.append(alias.strip())
    return ids


def _preferred_display_id(ids: list[str]) -> str:
    for prefix in ("CVE-", "GHSA-", "PYSEC-"):
        for item in ids:
            if item.startswith(prefix):
                return item
    return ids[0] if ids else "OSV-UNKNOWN"


@dataclass
class _MergedAdvisoryGroup:
    all_ids: list[str]
    highest_severity: Severity
    severity_note: str
    summary: str


_SEVERITY_PRIORITY: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
}


def deduplicate_confirmed_advisories(vulnerabilities: list[dict[str, Any]]) -> list[_MergedAdvisoryGroup]:
    """
    Merge OSV advisories connected via confirmed ``id`` / ``aliases`` edges only.

    Explicitly skips ``withdrawn`` advisories and NEVER merges ``related`` advisories.
    """
    active = [v for v in vulnerabilities if isinstance(v, dict) and not is_withdrawn_advisory(v)]
    if not active:
        return []

    n = len(active)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    id_owner: dict[str, int] = {}
    for idx, vuln in enumerate(active):
        for adv_id in _confirmed_advisory_ids(vuln):
            if adv_id in id_owner:
                union(idx, id_owner[adv_id])
            else:
                id_owner[adv_id] = idx

    groups_by_root: dict[int, list[dict[str, Any]]] = {}
    for idx, vuln in enumerate(active):
        groups_by_root.setdefault(find(idx), []).append(vuln)

    merged: list[_MergedAdvisoryGroup] = []
    for members in groups_by_root.values():
        combined_ids: list[str] = []
        best_severity = Severity.LOW
        best_note = ""
        best_summary = ""

        for idx_in_group, vuln in enumerate(members):
            for adv_id in _confirmed_advisory_ids(vuln):
                if adv_id not in combined_ids:
                    combined_ids.append(adv_id)
            sev, note = get_osv_severity(vuln)
            if idx_in_group == 0 or _SEVERITY_PRIORITY[sev] > _SEVERITY_PRIORITY[best_severity]:
                best_severity = sev
                best_note = note
            summary = vuln.get("summary") or vuln.get("details") or ""
            if isinstance(summary, str) and summary.strip() and not best_summary:
                best_summary = summary.strip().splitlines()[0][:240]

        merged.append(
            _MergedAdvisoryGroup(
                all_ids=sorted(set(combined_ids)),
                highest_severity=best_severity,
                severity_note=best_note,
                summary=best_summary or "No advisory summary provided.",
            )
        )

    merged.sort(
        key=lambda g: (-_SEVERITY_PRIORITY[g.highest_severity], _preferred_display_id(g.all_ids))
    )
    return merged


def _parse_version_for_ecosystem(raw: str, ecosystem: Ecosystem) -> Version | None:
    cleaned = raw.strip()
    if ecosystem == Ecosystem.NPM and cleaned.startswith(("v", "V")):
        cleaned = cleaned[1:]
    try:
        return Version(cleaned)
    except InvalidVersion:
        return None


def _version_in_osv_range(
    resolved_ver: Version,
    range_obj: dict[str, Any],
    ecosystem: Ecosystem,
) -> bool | None:
    """Evaluate an OSV ECOSYSTEM/SEMVER range against a resolved version.

    Returns None when the range type or all boundary versions cannot be parsed.
    """
    range_type = str(range_obj.get("type") or "").strip().upper()
    if range_type not in {"ECOSYSTEM", "SEMVER"}:
        return None

    events = range_obj.get("events")
    if not isinstance(events, list) or not events:
        return None

    in_range = False
    parsed_any = False
    for event in events:
        if not isinstance(event, dict):
            continue
        if "introduced" in event:
            intro = str(event["introduced"] or "").strip()
            if intro == "0":
                in_range = True
                parsed_any = True
            else:
                intro_ver = _parse_version_for_ecosystem(intro, ecosystem)
                if intro_ver is None:
                    return None
                parsed_any = True
                if resolved_ver >= intro_ver:
                    in_range = True
        elif "fixed" in event:
            fixed_ver = _parse_version_for_ecosystem(str(event["fixed"] or ""), ecosystem)
            if fixed_ver is None:
                return None
            parsed_any = True
            if in_range and resolved_ver >= fixed_ver:
                in_range = False
        elif "last_affected" in event:
            last_ver = _parse_version_for_ecosystem(str(event["last_affected"] or ""), ecosystem)
            if last_ver is None:
                return None
            parsed_any = True
            if in_range and resolved_ver > last_ver:
                in_range = False

    return in_range if parsed_any else None


def advisory_affects_dependency(
    vulnerability: dict[str, Any],
    dependency: ParsedDependency,
) -> bool:
    """Verify whether an OSV advisory's ``affected`` metadata applies to ``dependency``.

    When ``affected`` is absent or empty (e.g., unhydrated minimal payloads), we do not
    discard the advisory. When ``affected`` metadata is present with versions/ranges, at
    least one matching package entry must cover ``dependency.resolved_version``.
    """
    if not dependency.resolved_version:
        return False

    raw_affected = vulnerability.get("affected")
    if raw_affected is None or (isinstance(raw_affected, list) and len(raw_affected) == 0):
        return True
    if not isinstance(raw_affected, list):
        return True

    target_parsed = _parse_version_for_ecosystem(dependency.resolved_version, dependency.ecosystem)
    matching_entries: list[dict[str, Any]] = []
    for entry in raw_affected:
        if not isinstance(entry, dict):
            continue
        pkg = entry.get("package")
        if not isinstance(pkg, dict):
            continue
        eco = str(pkg.get("ecosystem") or "").strip()
        pkg_name = str(pkg.get("name") or "").strip()
        if not eco or not pkg_name:
            continue
        if eco.lower() != dependency.ecosystem.value.lower():
            continue
        if dependency.ecosystem == Ecosystem.PYPI:
            normalized_pkg = canonicalize_name(pkg_name)
        else:
            normalized_pkg = pkg_name.lower()
        if normalized_pkg == dependency.canonical_name:
            matching_entries.append(entry)

    # Advisory specifies affected packages explicitly, and none match this package
    if not matching_entries:
        return False

    for entry in matching_entries:
        versions = entry.get("versions")
        ranges = entry.get("ranges")
        has_versions = isinstance(versions, list) and len(versions) > 0
        has_ranges = isinstance(ranges, list) and len(ranges) > 0

        if not has_versions and not has_ranges:
            return True

        if has_versions:
            for item in versions:
                if not isinstance(item, str):
                    continue
                if item.strip() == dependency.resolved_version:
                    return True
                if target_parsed is not None:
                    item_ver = _parse_version_for_ecosystem(item, dependency.ecosystem)
                    if item_ver is not None and item_ver == target_parsed:
                        return True

        if has_ranges:
            if target_parsed is None:
                return True
            unparseable_range = False
            for range_obj in ranges:
                if not isinstance(range_obj, dict):
                    continue
                matched = _version_in_osv_range(target_parsed, range_obj, dependency.ecosystem)
                if matched is True:
                    return True
                if matched is None:
                    unparseable_range = True
            if unparseable_range:
                return True

    return False


def build_osv_findings_for_dependency(
    dependency: ParsedDependency,
    vulnerabilities: list[dict[str, Any]],
) -> list[ScannerFinding]:
    """Convert deduplicated OSV advisories into ``known_vuln`` findings for one dependency."""
    if not dependency.resolved_version:
        return []

    applicable = [
        vuln
        for vuln in vulnerabilities
        if isinstance(vuln, dict) and advisory_affects_dependency(vuln, dependency)
    ]
    groups = deduplicate_confirmed_advisories(applicable)
    findings: list[ScannerFinding] = []
    for group in groups:
        primary_id = _preferred_display_id(group.all_ids)
        aliases_note = (
            f" (aliases: {', '.join(i for i in group.all_ids if i != primary_id)})"
            if len(group.all_ids) > 1
            else ""
        )
        findings.append(
            ScannerFinding(
                type=FindingType.KNOWN_VULN,
                severity=group.highest_severity,
                file=dependency.file_path,
                line=dependency.line,
                title=f"Known vulnerability {primary_id} in {dependency.canonical_name}=={dependency.resolved_version}",
                evidence=(
                    f"{dependency.ecosystem.value} package '{dependency.canonical_name}' "
                    f"version '{dependency.resolved_version}' matched advisory {primary_id}"
                    f"{aliases_note}. Severity derived from {group.severity_note}. "
                    f"Summary: {group.summary}"
                ),
            )
        )
    return findings
