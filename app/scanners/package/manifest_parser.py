"""Static dependency manifest parser using ScannerContext (never executes repo code)."""

import json
from pathlib import Path
import posixpath
import re
import tomllib
from urllib.parse import urlsplit

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from app.core.logging import redact_sensitive_text
from app.scanners.context import ScannerContext
from app.scanners.package.models import (
    DependencySourceType,
    Ecosystem,
    ManifestParseOutcome,
    ParsedDependency,
)
from app.scanners.package.version_utils import analyze_single_requirement

_PUBLIC_PYPI_HOSTS = frozenset({"pypi.org", "files.pythonhosted.org"})
_VCS_PREFIXES = ("git+", "hg+", "svn+", "bzr+")
_UNSUPPORTED_MANIFEST_NAMES = frozenset(
    {
        "setup.py",
        "setup.cfg",
        "pipfile",
        "yarn.lock",
        "pnpm-lock.yaml",
        "npm-shrinkwrap.json",
        "environment.yml",
        "environment.yaml",
    }
)
_EXACT_NPM_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")


def _is_requirements_txt(rel_path: str) -> bool:
    name = rel_path.rsplit("/", 1)[-1].lower()
    if name in {"constraints.txt"}:
        return True
    if name.startswith("constraints") and name.endswith(".txt"):
        return True
    if name == "requirements.txt" or (name.startswith("requirements") and name.endswith((".txt", ".in"))):
        return True
    if "/requirements/" in f"/{rel_path.lower()}" and name.endswith((".txt", ".in")):
        return True
    return False


def _resolve_nested_path(base_file: str, raw_target: str) -> str | None:
    target = raw_target.strip().strip("'\"")
    if (
        not target
        or target.startswith("/")
        or "\\" in target
        or ":" in target
        or "\x00" in target
    ):
        return None
    base_dir = posixpath.dirname(base_file)
    joined = posixpath.normpath(posixpath.join(base_dir, target))
    if joined.startswith("../") or joined == ".." or joined.startswith("/"):
        return None
    return joined


def _is_public_pypi_url(raw_url: str) -> bool:
    try:
        parsed = urlsplit(raw_url.strip())
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    return parsed.scheme.lower() == "https" and host in _PUBLIC_PYPI_HOSTS


def _strip_inline_comment(line: str) -> str:
    # Strip unquoted '#' comment only when preceded by whitespace or at start
    if line.startswith("#"):
        return ""
    idx = line.find(" #")
    if idx != -1:
        return line[:idx].rstrip()
    tab_idx = line.find("\t#")
    if tab_idx != -1:
        return line[:tab_idx].rstrip()
    return line


def _classify_non_registry_line(line: str) -> DependencySourceType | None:
    lower = line.lower()
    if lower.startswith(_VCS_PREFIXES) or "git+" in lower or "hg+" in lower:
        return DependencySourceType.VCS
    if lower.startswith(("http://", "https://", "file://", "./", "../", "/")):
        if lower.startswith("file://") or lower.startswith(("./", "../", "/")):
            return DependencySourceType.LOCAL_PATH
        return DependencySourceType.DIRECT_URL
    if lower.endswith((".whl", ".tar.gz", ".zip")) and " " not in lower:
        return DependencySourceType.LOCAL_PATH
    return None


def _extract_name_from_url_or_editable(raw_text: str) -> str:
    cleaned = redact_sensitive_text(raw_text.strip())
    if "#egg=" in cleaned:
        return cleaned.split("#egg=", 1)[1].split("&", 1)[0].strip() or "unknown-direct-dep"
    tail = cleaned.rstrip("/").rsplit("/", 1)[-1]
    return tail or "unknown-direct-dep"


def parse_repository_manifests(
    context: ScannerContext,
    *,
    max_dependencies: int = 200,
    max_include_depth: int = 5,
) -> ManifestParseOutcome:
    """Statically parse supported dependency manifests via ScannerContext."""
    outcome = ManifestParseOutcome()
    manifest_paths = sorted(context.dependency_manifests)
    visited_req_files: set[str] = set()

    def _add_dependency(dep: ParsedDependency) -> bool:
        if len(outcome.dependencies) >= max_dependencies:
            outcome.truncated_dependencies += 1
            return False
        outcome.dependencies.append(dep)
        return True

    def _parse_req_file(rel_path: str, *, depth: int, stack: tuple[str, ...]) -> None:
        context.check_cancelled()
        if rel_path in stack:
            outcome.warnings.append(
                f"Detected nested requirements inclusion cycle at '{rel_path}'; skipped."
            )
            return
        if depth > max_include_depth:
            outcome.unsafe_includes += 1
            outcome.warnings.append(
                f"Exceeded max requirements include depth ({max_include_depth}) at '{rel_path}'."
            )
            return
        if rel_path in visited_req_files:
            return
        visited_req_files.add(rel_path)

        try:
            content = context.read_file(rel_path)
        except Exception:
            outcome.malformed_entries += 1
            outcome.warnings.append(f"Unable to read manifest '{rel_path}'.")
            return

        # Join backslash-escaped line continuations while tracking starting line numbers
        logical_lines: list[tuple[int, str]] = []
        buf = ""
        start_line = 0
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            stripped = raw_line.strip()
            if not buf:
                start_line = line_no
            if stripped.endswith("\\"):
                buf = f"{buf} {stripped[:-1]}".strip() if buf else stripped[:-1].strip()
                continue
            full_line = f"{buf} {stripped}".strip() if buf else stripped
            buf = ""
            logical_lines.append((start_line, full_line))
        if buf:
            logical_lines.append((start_line, buf))

        # Pre-scan for custom index directives inside this requirements file
        has_private_index = False
        for _ln, raw in logical_lines:
            cleaned = _strip_inline_comment(raw).strip()
            for flag in ("--index-url", "-i", "--extra-index-url", "--find-links", "-f"):
                if cleaned.startswith(f"{flag} ") or cleaned.startswith(f"{flag}="):
                    val = cleaned[len(flag) :].lstrip(" =").strip()
                    if val and not _is_public_pypi_url(val):
                        has_private_index = True

        for line_no, raw in logical_lines:
            context.check_cancelled()
            line = _strip_inline_comment(raw).strip()
            if not line:
                continue

            # Handle nested -r / --requirement / -c / --constraint directives
            include_target: str | None = None
            for flag in ("-r", "--requirement", "-c", "--constraint"):
                if line == flag:
                    include_target = ""
                    break
                if line.startswith(f"{flag} ") or line.startswith(f"{flag}="):
                    include_target = line[len(flag) :].lstrip(" =").strip()
                    break
            if include_target is not None:
                resolved = _resolve_nested_path(rel_path, include_target)
                if resolved is None or resolved not in context.eligible_paths:
                    outcome.unsafe_includes += 1
                    outcome.warnings.append(
                        f"Skipped unsafe or missing nested manifest reference at {rel_path}:{line_no}."
                    )
                else:
                    _parse_req_file(resolved, depth=depth + 1, stack=(*stack, rel_path))
                continue

            # Handle editable installs (-e / --editable)
            if line.startswith(("-e ", "--editable ", "--editable=")):
                target = line.split(" ", 1)[1].strip() if " " in line else line.split("=", 1)[1].strip()
                src_type = _classify_non_registry_line(target) or DependencySourceType.LOCAL_PATH
                name = _extract_name_from_url_or_editable(target)
                outcome.unsupported_sources += 1
                _add_dependency(
                    ParsedDependency(
                        raw_name=name,
                        canonical_name=canonicalize_name(name) if name else "unknown",
                        ecosystem=Ecosystem.PYPI,
                        file_path=rel_path,
                        line=line_no,
                        requirement_text=redact_sensitive_text(line),
                        source_type=src_type,
                        scope=rel_path,
                    )
                )
                continue

            # Skip pip options (--hash, --no-binary, --trusted-host, etc.)
            if line.startswith("-"):
                continue

            # Strip trailing --hash=... options on requirement lines
            if " --" in line:
                line = line.split(" --", 1)[0].strip()

            direct_source = _classify_non_registry_line(line)
            if direct_source is not None:
                name = _extract_name_from_url_or_editable(line)
                outcome.unsupported_sources += 1
                _add_dependency(
                    ParsedDependency(
                        raw_name=name,
                        canonical_name=canonicalize_name(name) if name else "unknown",
                        ecosystem=Ecosystem.PYPI,
                        file_path=rel_path,
                        line=line_no,
                        requirement_text=redact_sensitive_text(line),
                        source_type=direct_source,
                        scope=rel_path,
                    )
                )
                continue

            try:
                req = Requirement(line)
            except InvalidRequirement:
                outcome.malformed_entries += 1
                outcome.warnings.append(
                    f"Malformed requirement entry at {rel_path}:{line_no}."
                )
                continue

            canonical = canonicalize_name(req.name)
            if req.url is not None:
                url_lower = req.url.lower()
                src_type = (
                    DependencySourceType.VCS
                    if url_lower.startswith(_VCS_PREFIXES)
                    else DependencySourceType.LOCAL_PATH
                    if url_lower.startswith("file://")
                    else DependencySourceType.DIRECT_URL
                )
                outcome.unsupported_sources += 1
                _add_dependency(
                    ParsedDependency(
                        raw_name=req.name,
                        canonical_name=canonical,
                        ecosystem=Ecosystem.PYPI,
                        file_path=rel_path,
                        line=line_no,
                        requirement_text=redact_sensitive_text(line),
                        marker_text=str(req.marker) if req.marker else None,
                        source_type=src_type,
                        scope=rel_path,
                    )
                )
                continue

            if has_private_index:
                outcome.unsupported_sources += 1
                src_type = DependencySourceType.PRIVATE_INDEX
            else:
                src_type = DependencySourceType.PUBLIC_REGISTRY

            exact_ver, ver_status = analyze_single_requirement(req)
            _add_dependency(
                ParsedDependency(
                    raw_name=req.name,
                    canonical_name=canonical,
                    ecosystem=Ecosystem.PYPI,
                    file_path=rel_path,
                    line=line_no,
                    requirement_text=redact_sensitive_text(line),
                    specifier_text=str(req.specifier),
                    marker_text=str(req.marker) if req.marker else None,
                    resolved_version=exact_ver,
                    source_type=src_type,
                    scope=f"{rel_path}|{req.marker}" if req.marker else rel_path,
                    is_exact_pin=(exact_ver is not None and ver_status in {"consistent", "conditional"}),
                )
            )

    def _parse_pyproject_toml(rel_path: str) -> None:
        context.check_cancelled()
        try:
            data = tomllib.loads(context.read_file(rel_path))
        except Exception:
            outcome.malformed_entries += 1
            outcome.warnings.append(f"Unable to parse pyproject.toml at '{rel_path}'.")
            return
        if not isinstance(data, dict):
            outcome.malformed_entries += 1
            return

        project_tbl = data.get("project") if isinstance(data.get("project"), dict) else {}
        tool_tbl = data.get("tool") if isinstance(data.get("tool"), dict) else {}
        poetry_tbl = tool_tbl.get("poetry") if isinstance(tool_tbl.get("poetry"), dict) else {}
        uv_tbl = tool_tbl.get("uv") if isinstance(tool_tbl.get("uv"), dict) else {}

        # Detect non-PyPI custom index/source configuration
        has_custom_source = False
        poetry_sources = poetry_tbl.get("source")
        if isinstance(poetry_sources, list):
            for src in poetry_sources:
                if isinstance(src, dict) and isinstance(src.get("url"), str) and not _is_public_pypi_url(src["url"]):
                    has_custom_source = True
        uv_sources = uv_tbl.get("sources") if isinstance(uv_tbl.get("sources"), dict) else {}

        pep621_items: list[tuple[str, str]] = []
        if isinstance(project_tbl.get("dependencies"), list):
            for item in project_tbl["dependencies"]:
                if isinstance(item, str):
                    pep621_items.append(("project.dependencies", item))
        opt_deps = project_tbl.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group_name, group_list in opt_deps.items():
                if isinstance(group_list, list):
                    for item in group_list:
                        if isinstance(item, str):
                            pep621_items.append((f"optional:{group_name}", item))
        dep_groups = data.get("dependency-groups")
        if isinstance(dep_groups, dict):
            for group_name, group_list in dep_groups.items():
                if isinstance(group_list, list):
                    for item in group_list:
                        if isinstance(item, str):
                            pep621_items.append((f"group:{group_name}", item))

        for scope_name, raw_req in pep621_items:
            try:
                req = Requirement(raw_req.strip())
            except InvalidRequirement:
                outcome.malformed_entries += 1
                outcome.warnings.append(f"Malformed dependency entry in '{rel_path}' ({scope_name}).")
                continue

            canonical = canonicalize_name(req.name)
            uv_override = uv_sources.get(req.name) or uv_sources.get(canonical)
            is_private_src = (
                has_custom_source
                or req.url is not None
                or (
                    isinstance(uv_override, dict)
                    and any(k in uv_override for k in ("git", "path", "url", "index"))
                )
            )
            if is_private_src:
                outcome.unsupported_sources += 1
            exact_ver, ver_status = analyze_single_requirement(req)
            _add_dependency(
                ParsedDependency(
                    raw_name=req.name,
                    canonical_name=canonical,
                    ecosystem=Ecosystem.PYPI,
                    file_path=rel_path,
                    line=0,
                    requirement_text=redact_sensitive_text(raw_req),
                    specifier_text=str(req.specifier),
                    marker_text=str(req.marker) if req.marker else None,
                    resolved_version=exact_ver,
                    source_type=(
                        DependencySourceType.PRIVATE_INDEX
                        if is_private_src
                        else DependencySourceType.PUBLIC_REGISTRY
                    ),
                    scope=f"{rel_path}|{scope_name}",
                    is_exact_pin=(exact_ver is not None and ver_status in {"consistent", "conditional"}),
                )
            )

        # Poetry dependencies table
        poetry_groups: list[tuple[str, dict]] = []
        if isinstance(poetry_tbl.get("dependencies"), dict):
            poetry_groups.append(("poetry.dependencies", poetry_tbl["dependencies"]))
        if isinstance(poetry_tbl.get("dev-dependencies"), dict):
            poetry_groups.append(("poetry.dev-dependencies", poetry_tbl["dev-dependencies"]))
        if isinstance(poetry_tbl.get("group"), dict):
            for gname, gdata in poetry_tbl["group"].items():
                if isinstance(gdata, dict) and isinstance(gdata.get("dependencies"), dict):
                    poetry_groups.append((f"poetry.group.{gname}", gdata["dependencies"]))

        for scope_name, dep_map in poetry_groups:
            for pkg_name, spec_val in dep_map.items():
                if pkg_name.lower() == "python":
                    continue
                canonical = canonicalize_name(pkg_name)
                is_private = has_custom_source
                exact_ver: str | None = None
                spec_str = ""
                if isinstance(spec_val, str):
                    spec_str = spec_val.strip()
                elif isinstance(spec_val, dict):
                    if any(k in spec_val for k in ("git", "path", "url", "source")):
                        is_private = True
                    if isinstance(spec_val.get("version"), str):
                        spec_str = spec_val["version"].strip()
                if is_private:
                    outcome.unsupported_sources += 1

                if spec_str.startswith("==") and "*" not in spec_str:
                    try:
                        exact_ver = str(Version(spec_str[2:].strip()))
                    except InvalidVersion:
                        exact_ver = None
                elif spec_str and spec_str[0].isdigit():
                    try:
                        exact_ver = str(Version(spec_str))
                    except InvalidVersion:
                        exact_ver = None

                _add_dependency(
                    ParsedDependency(
                        raw_name=pkg_name,
                        canonical_name=canonical,
                        ecosystem=Ecosystem.PYPI,
                        file_path=rel_path,
                        line=0,
                        requirement_text=redact_sensitive_text(f"{pkg_name} {spec_str}".strip()),
                        specifier_text=spec_str,
                        resolved_version=exact_ver,
                        source_type=(
                            DependencySourceType.PRIVATE_INDEX
                            if is_private
                            else DependencySourceType.PUBLIC_REGISTRY
                        ),
                        scope=f"{rel_path}|{scope_name}",
                        is_exact_pin=exact_ver is not None,
                    )
                )

    def _parse_poetry_or_uv_lock(rel_path: str) -> None:
        context.check_cancelled()
        try:
            data = tomllib.loads(context.read_file(rel_path))
        except Exception:
            outcome.malformed_entries += 1
            outcome.warnings.append(f"Unable to parse lockfile '{rel_path}'.")
            return
        packages = data.get("package") if isinstance(data, dict) else None
        if not isinstance(packages, list):
            outcome.malformed_entries += 1
            return

        for idx, pkg in enumerate(packages, start=1):
            if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
                continue
            name = pkg["name"].strip()
            version = pkg.get("version")
            source = pkg.get("source") if isinstance(pkg.get("source"), dict) else {}
            src_type = DependencySourceType.PUBLIC_REGISTRY
            if source:
                stype = str(source.get("type", "")).lower()
                reg = str(source.get("registry", "")).strip()
                url = str(source.get("url", "")).strip()
                if stype in {"git"} or "git" in source:
                    src_type = DependencySourceType.VCS
                elif stype in {"directory", "file"} or "path" in source or "directory" in source:
                    src_type = DependencySourceType.LOCAL_PATH
                elif stype == "url" or (url and not _is_public_pypi_url(url)):
                    src_type = DependencySourceType.DIRECT_URL
                elif reg and not _is_public_pypi_url(reg):
                    src_type = DependencySourceType.PRIVATE_INDEX
                elif stype == "legacy":
                    src_type = DependencySourceType.PRIVATE_INDEX

            if src_type != DependencySourceType.PUBLIC_REGISTRY:
                outcome.unsupported_sources += 1

            resolved_ver: str | None = None
            if isinstance(version, str) and version.strip():
                try:
                    resolved_ver = str(Version(version.strip()))
                except InvalidVersion:
                    resolved_ver = None

            _add_dependency(
                ParsedDependency(
                    raw_name=name,
                    canonical_name=canonicalize_name(name),
                    ecosystem=Ecosystem.PYPI,
                    file_path=rel_path,
                    line=0,
                    requirement_text=f"{name}=={resolved_ver}" if resolved_ver else name,
                    specifier_text=f"=={resolved_ver}" if resolved_ver else "",
                    marker_text=pkg.get("markers") if isinstance(pkg.get("markers"), str) else None,
                    resolved_version=resolved_ver,
                    source_type=src_type,
                    scope=f"{rel_path}#{idx}",
                    is_exact_pin=resolved_ver is not None,
                    is_lockfile=True,
                )
            )

    def _parse_pipfile_lock(rel_path: str) -> None:
        context.check_cancelled()
        try:
            data = json.loads(context.read_file(rel_path))
        except Exception:
            outcome.malformed_entries += 1
            outcome.warnings.append(f"Unable to parse Pipfile.lock '{rel_path}'.")
            return
        if not isinstance(data, dict):
            outcome.malformed_entries += 1
            return

        for section in ("default", "develop"):
            entries = data.get(section)
            if not isinstance(entries, dict):
                continue
            for pkg_name, meta in entries.items():
                if not isinstance(meta, dict):
                    continue
                src_type = DependencySourceType.PUBLIC_REGISTRY
                if "git" in meta or "hg" in meta or "svn" in meta:
                    src_type = DependencySourceType.VCS
                elif "path" in meta or "file" in meta:
                    src_type = DependencySourceType.LOCAL_PATH
                elif "index" in meta:
                    src_type = DependencySourceType.PRIVATE_INDEX
                if src_type != DependencySourceType.PUBLIC_REGISTRY:
                    outcome.unsupported_sources += 1

                raw_ver = meta.get("version", "")
                resolved_ver: str | None = None
                if isinstance(raw_ver, str) and raw_ver.startswith("=="):
                    try:
                        resolved_ver = str(Version(raw_ver[2:].strip()))
                    except InvalidVersion:
                        resolved_ver = None

                _add_dependency(
                    ParsedDependency(
                        raw_name=pkg_name,
                        canonical_name=canonicalize_name(pkg_name),
                        ecosystem=Ecosystem.PYPI,
                        file_path=rel_path,
                        line=0,
                        requirement_text=f"{pkg_name}{raw_ver}",
                        specifier_text=str(raw_ver),
                        marker_text=meta.get("markers") if isinstance(meta.get("markers"), str) else None,
                        resolved_version=resolved_ver,
                        source_type=src_type,
                        scope=f"{rel_path}|{section}",
                        is_exact_pin=resolved_ver is not None,
                        is_lockfile=True,
                    )
                )

    def _parse_package_json(rel_path: str) -> None:
        context.check_cancelled()
        try:
            data = json.loads(context.read_file(rel_path))
        except Exception:
            outcome.malformed_entries += 1
            outcome.warnings.append(f"Unable to parse package.json '{rel_path}'.")
            return
        if not isinstance(data, dict):
            return

        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg_name, spec in deps.items():
                if not isinstance(spec, str):
                    continue
                spec_clean = spec.strip()
                src_type = DependencySourceType.PUBLIC_REGISTRY
                if spec_clean.startswith(("git+", "github:", "git://")):
                    src_type = DependencySourceType.VCS
                elif spec_clean.startswith(("file:", "workspace:", "link:", "./", "../", "/")):
                    src_type = DependencySourceType.LOCAL_PATH
                elif spec_clean.startswith(("http://", "https://")):
                    src_type = DependencySourceType.DIRECT_URL
                if src_type != DependencySourceType.PUBLIC_REGISTRY:
                    outcome.unsupported_sources += 1

                exact = spec_clean if _EXACT_NPM_VERSION_RE.match(spec_clean) else None
                _add_dependency(
                    ParsedDependency(
                        raw_name=pkg_name,
                        canonical_name=pkg_name.strip().lower(),
                        ecosystem=Ecosystem.NPM,
                        file_path=rel_path,
                        line=0,
                        requirement_text=redact_sensitive_text(f"{pkg_name}@{spec_clean}"),
                        specifier_text=spec_clean,
                        resolved_version=exact,
                        source_type=src_type,
                        scope=f"{rel_path}|{section}",
                        is_exact_pin=exact is not None,
                    )
                )

    def _parse_package_lock_json(rel_path: str) -> None:
        context.check_cancelled()
        try:
            data = json.loads(context.read_file(rel_path))
        except Exception:
            outcome.malformed_entries += 1
            outcome.warnings.append(f"Unable to parse package-lock.json '{rel_path}'.")
            return
        if not isinstance(data, dict):
            return

        packages_tbl = data.get("packages")
        if isinstance(packages_tbl, dict):
            for pkg_key, pkg_meta in packages_tbl.items():
                if not pkg_key or not isinstance(pkg_meta, dict):
                    continue
                # Extract package name from node_modules/<name> or node_modules/@scope/name
                parts = pkg_key.split("node_modules/")
                name = parts[-1].strip() if parts[-1] else ""
                if not name:
                    continue
                ver = pkg_meta.get("version")
                exact = ver.strip() if isinstance(ver, str) and _EXACT_NPM_VERSION_RE.match(ver.strip()) else None
                src_type = (
                    DependencySourceType.LOCAL_PATH
                    if pkg_meta.get("link") is True
                    else DependencySourceType.PUBLIC_REGISTRY
                )
                _add_dependency(
                    ParsedDependency(
                        raw_name=name,
                        canonical_name=name.lower(),
                        ecosystem=Ecosystem.NPM,
                        file_path=rel_path,
                        line=0,
                        requirement_text=f"{name}@{exact}" if exact else name,
                        specifier_text=exact or "",
                        resolved_version=exact,
                        source_type=src_type,
                        scope=f"{rel_path}|{pkg_key}",
                        is_exact_pin=exact is not None,
                        is_lockfile=True,
                    )
                )

    for rel_path in manifest_paths:
        filename_lower = rel_path.rsplit("/", 1)[-1].lower()
        if _is_requirements_txt(rel_path):
            _parse_req_file(rel_path, depth=0, stack=())
        elif filename_lower == "pyproject.toml":
            _parse_pyproject_toml(rel_path)
        elif filename_lower in {"poetry.lock", "uv.lock"}:
            _parse_poetry_or_uv_lock(rel_path)
        elif filename_lower == "pipfile.lock":
            _parse_pipfile_lock(rel_path)
        elif filename_lower == "package.json":
            _parse_package_json(rel_path)
        elif filename_lower == "package-lock.json":
            _parse_package_lock_json(rel_path)
        elif filename_lower in _UNSUPPORTED_MANIFEST_NAMES:
            outcome.unsupported_manifests += 1
            outcome.warnings.append(
                f"Manifest format '{rel_path}' is not supported for static dependency checking."
            )

    if outcome.truncated_dependencies > 0:
        outcome.warnings.append(
            f"Dependency count exceeded limit ({max_dependencies}); "
            f"{outcome.truncated_dependencies} additional declarations were omitted."
        )

    return outcome
