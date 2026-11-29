"""PEP 440 version extraction and constraint consistency utilities (fixed from Member 1)."""

from collections.abc import Iterable

from packaging.requirements import Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version


def get_exact_version(requirement: Requirement | str) -> str | None:
    """Extract an exact pinned version only if unconditional and consistent across all specifiers."""
    try:
        req = Requirement(requirement) if isinstance(requirement, str) else requirement
        if req.marker:
            return None

        exact_versions: list[Version] = []
        for spec in req.specifier:
            if spec.operator == "==" and "*" not in spec.version:
                exact_versions.append(Version(spec.version))

        if not exact_versions:
            return None

        unique = set(exact_versions)
        if len(unique) != 1:
            return None

        candidate = next(iter(unique))
        if not req.specifier.contains(candidate, prereleases=True):
            return None
        return str(candidate)
    except (ValueError, InvalidVersion, InvalidSpecifier):
        return None


def analyze_single_requirement(requirement: Requirement | str) -> tuple[str | None, str]:
    """Analyze a single Requirement without discarding conditional markers prematurely.

    Returns:
        (exact_version, status) where status is one of:
        'consistent', 'conditional', 'unpinned', 'conflict', 'unsupported'
    """
    try:
        req = Requirement(requirement) if isinstance(requirement, str) else requirement
    except (ValueError, InvalidSpecifier):
        return None, "unsupported"

    version, status = get_consistent_exact_version([req], ignore_markers=True)
    if req.marker is not None and status == "consistent":
        return version, "conditional"
    return version, status


def get_consistent_exact_version(
    requirements: Iterable[Requirement | str],
    *,
    ignore_markers: bool = False,
) -> tuple[str | None, str]:
    """Check whether requirement constraints agree on an exact version or conflict.

    Fixes Member 1's PEP 440 `~=` bug:
    - `~=1.4` -> `>=1.4, <2.0` (2-segment compatible release increments major)
    - `~=1.4.5` -> `>=1.4.5, <1.5` (3-segment compatible release increments minor)
    """
    try:
        parsed = [Requirement(r) if isinstance(r, str) else r for r in requirements]
    except (ValueError, InvalidSpecifier):
        return None, "unsupported"

    if not parsed:
        return None, "unpinned"

    if not ignore_markers and any(req.marker for req in parsed):
        return None, "conditional"

    specifiers = [spec for req in parsed for spec in req.specifier]
    if not specifiers:
        return None, "unpinned"

    exact_versions: list[Version] = []
    for spec in specifiers:
        if spec.operator == "===":
            return None, "unsupported"
        if spec.operator == "==" and "*" not in spec.version:
            try:
                exact_versions.append(Version(spec.version))
            except InvalidVersion:
                return None, "unsupported"

    combined_specset = SpecifierSet(",".join(str(s) for s in specifiers))

    if exact_versions:
        unique_versions = set(exact_versions)
        if len(unique_versions) != 1:
            return None, "conflict"
        exact_version = unique_versions.pop()
        try:
            if not combined_specset.contains(exact_version, prereleases=True):
                return None, "conflict"
        except (InvalidVersion, InvalidSpecifier):
            return None, "unsupported"
        return str(exact_version), "consistent"

    lower_bound: Version | None = None
    lower_inclusive = False
    upper_bound: Version | None = None
    upper_inclusive = False
    excluded_versions: set[Version] = set()
    wildcard_exclusions: list[str] = []

    def update_lower(version: Version, inclusive: bool) -> None:
        nonlocal lower_bound, lower_inclusive
        if (
            lower_bound is None
            or version > lower_bound
            or (version == lower_bound and not inclusive and lower_inclusive)
        ):
            lower_bound = version
            lower_inclusive = inclusive

    def update_upper(version: Version, inclusive: bool) -> None:
        nonlocal upper_bound, upper_inclusive
        if (
            upper_bound is None
            or version < upper_bound
            or (version == upper_bound and not inclusive and upper_inclusive)
        ):
            upper_bound = version
            upper_inclusive = inclusive

    for spec in specifiers:
        operator = spec.operator
        version_text = spec.version
        try:
            if operator in (">=", ">", "<=", "<"):
                ver = Version(version_text)
                if operator in (">=", ">"):
                    update_lower(ver, operator == ">=")
                else:
                    update_upper(ver, operator == "<=")
            elif operator == "==" and "*" in version_text:
                if not version_text.endswith(".*"):
                    return None, "unsupported"
                prefix = Version(version_text[:-2])
                release = prefix.release
                if not release:
                    return None, "unsupported"
                lower_ver = Version(".".join(map(str, release)))
                upper_release = release[:-1] + (release[-1] + 1,)
                upper_ver = Version(".".join(map(str, upper_release)))
                update_lower(lower_ver, True)
                update_upper(upper_ver, False)
            elif operator == "~=":
                ver = Version(version_text)
                release = ver.release
                if len(release) < 2:
                    return None, "unsupported"
                update_lower(ver, True)
                # PEP 440: ~=X.Y means >=X.Y, ==X.* (<X+1); ~=X.Y.Z means >=X.Y.Z, ==X.Y.* (<X.Y+1)
                upper_release = release[:-2] + (release[-2] + 1,)
                upper_ver = Version(".".join(map(str, upper_release)))
                update_upper(upper_ver, False)
            elif operator == "!=":
                if "*" in version_text:
                    if not version_text.endswith(".*"):
                        return None, "unsupported"
                    wildcard_exclusions.append(version_text[:-1])
                else:
                    excluded_versions.add(Version(version_text))
            else:
                return None, "unsupported"
        except (InvalidVersion, InvalidSpecifier, ValueError):
            return None, "unsupported"

    if lower_bound is not None and upper_bound is not None:
        if lower_bound > upper_bound:
            return None, "conflict"
        if lower_bound == upper_bound:
            if not (lower_inclusive and upper_inclusive):
                return None, "conflict"
            if lower_bound in excluded_versions:
                return None, "conflict"
            for prefix in wildcard_exclusions:
                if str(lower_bound).startswith(prefix):
                    return None, "conflict"
            if not combined_specset.contains(lower_bound, prereleases=True):
                return None, "conflict"

    return None, "unpinned"
