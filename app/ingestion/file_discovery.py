"""Static file discovery, classification, and safe encoding-tolerant source reading."""

from dataclasses import dataclass, field
import os
from pathlib import Path
import threading

from app.core.logging import redact_sensitive_text
from app.ingestion.exceptions import FileReadLimitError, IngestionTimeoutError
from app.schemas.repository import DiscoveredFile, FileClassification

EXCLUDED_DIRECTORIES: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".next",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "target",
        "coverage",
    }
)

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".webp",
        ".svg",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bin",
        ".pyc",
        ".pyo",
        ".pyd",
        ".whl",
        ".egg",
        ".jar",
        ".war",
        ".class",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".mp3",
        ".mp4",
        ".wav",
        ".avi",
        ".mov",
        ".sqlite",
        ".db",
    }
)

_DEPENDENCY_MANIFEST_FILENAMES: frozenset[str] = frozenset(
    {
        "requirements.txt",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "pipfile",
        "pipfile.lock",
        "poetry.lock",
        "uv.lock",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "npm-shrinkwrap.json",
        "environment.yml",
        "environment.yaml",
    }
)

_AI_CONFIG_FILENAMES: frozenset[str] = frozenset(
    {
        ".cursorrules",
        ".cursorignore",
        ".windsurfrules",
        ".clinerules",
        ".roomodes",
        "claude.md",
        "agents.md",
        "gemini.md",
        "codex.md",
        "copilot-instructions.md",
        "mcp.json",
        "mcp_config.json",
    }
)

_AI_CONFIG_DIRS: frozenset[str] = frozenset(
    {".cursor", ".windsurf", ".claude", ".gemini", ".codex", ".clinerules"}
)
_PYTHON_EXTS: frozenset[str] = frozenset({".py", ".pyi"})
_JS_EXTS: frozenset[str] = frozenset({".js", ".jsx", ".mjs", ".cjs"})
_TS_EXTS: frozenset[str] = frozenset({".ts", ".tsx", ".mts", ".cts"})
_DATA_CONFIG_EXTS: frozenset[str] = frozenset({".json", ".yaml", ".yml", ".toml"})
_UNSUPPORTED_SOURCE_EXTS: frozenset[str] = frozenset(
    {
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".kts",
        ".rb",
        ".php",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cs",
        ".swift",
        ".scala",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".sql",
        ".pl",
        ".lua",
        ".dart",
        ".r",
    }
)


@dataclass
class DiscoveryResult:
    """Discovered static analysis files, counts, and sanitized warnings."""

    files: list[DiscoveredFile] = field(default_factory=list)
    total_files: int = 0
    skipped_file_count: int = 0
    excluded_relevant_by_type: dict[str, int] = field(default_factory=dict)
    excluded_relevant_reasons: dict[str, int] = field(default_factory=dict)
    unsupported_source_file_count: int = 0
    unsupported_source_extensions: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def classify_relative_path(relative_posix: str) -> FileClassification | None:
    """Classify a repository-relative POSIX path for static security scanning."""
    parts = relative_posix.split("/")
    filename_lower = parts[-1].lower()
    parent_dirs_lower = {part.lower() for part in parts[:-1]}
    rel_lower = relative_posix.lower()
    ext = Path(filename_lower).suffix

    # Preserve .env and .env.* configuration files (never auto-exclude)
    if filename_lower == ".env" or filename_lower.startswith(".env."):
        return FileClassification.ENV_CONFIG

    # Preserve AI configuration & instruction files
    if (
        filename_lower in _AI_CONFIG_FILENAMES
        or filename_lower.startswith(".aider")
        or bool(parent_dirs_lower & _AI_CONFIG_DIRS)
        or rel_lower == ".github/copilot-instructions.md"
        or (rel_lower.startswith(".github/instructions/") and filename_lower.endswith(".instructions.md"))
    ):
        return FileClassification.AI_CONFIG

    # Dependency manifests and lockfiles
    if filename_lower in _DEPENDENCY_MANIFEST_FILENAMES or (
        filename_lower.startswith("requirements") and filename_lower.endswith(".txt")
    ):
        return FileClassification.DEPENDENCY_MANIFEST

    if ext in _PYTHON_EXTS:
        return FileClassification.PYTHON
    if ext in _JS_EXTS:
        return FileClassification.JAVASCRIPT
    if ext in _TS_EXTS:
        return FileClassification.TYPESCRIPT
    if ext in _DATA_CONFIG_EXTS:
        return FileClassification.CONFIG_DATA

    return None


def _is_binary_header(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            sample = fh.read(8192)
        return b"\x00" in sample
    except OSError:
        return True


def discover_repository_files(
    root_dir: Path,
    *,
    max_scanned_file_bytes: int,
    cancel_event: threading.Event | None = None,
) -> DiscoveryResult:
    """Walk an extracted repository safely without following symlinks."""
    resolved_root = root_dir.resolve()
    result = DiscoveryResult()

    for current_dir, dirnames, filenames in os.walk(resolved_root, topdown=True, followlinks=False):
        if cancel_event is not None and cancel_event.is_set():
            raise IngestionTimeoutError("File discovery was cancelled.")

        current_path = Path(current_dir)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            dir_path = current_path / dirname
            if dir_path.is_symlink():
                result.warnings.append(
                    redact_sensitive_text(
                        f"Skipped symbolic link directory: {dir_path.relative_to(resolved_root).as_posix()}"
                    )
                )
                continue
            if dirname.lower() in EXCLUDED_DIRECTORIES:
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            if cancel_event is not None and cancel_event.is_set():
                raise IngestionTimeoutError("File discovery was cancelled.")

            result.total_files += 1
            file_path = current_path / filename
            rel_posix = file_path.relative_to(resolved_root).as_posix()
            ext = Path(filename.lower()).suffix
            classification = classify_relative_path(rel_posix)

            def _record_excluded_relevant(reason: str) -> None:
                if classification is not None:
                    key = classification.value
                    result.excluded_relevant_by_type[key] = result.excluded_relevant_by_type.get(key, 0) + 1
                    result.excluded_relevant_reasons[reason] = result.excluded_relevant_reasons.get(reason, 0) + 1

            if file_path.is_symlink():
                result.skipped_file_count += 1
                _record_excluded_relevant("symlink")
                result.warnings.append(
                    redact_sensitive_text(f"Skipped symbolic link file: {rel_posix}")
                )
                continue

            try:
                stat_res = os.lstat(file_path)
            except OSError:
                result.skipped_file_count += 1
                _record_excluded_relevant("unreadable")
                result.warnings.append(
                    redact_sensitive_text(f"Skipped unreadable file: {rel_posix}")
                )
                continue

            if stat_res.st_size > max_scanned_file_bytes:
                result.skipped_file_count += 1
                _record_excluded_relevant("oversized")
                result.warnings.append(
                    redact_sensitive_text(
                        f"Skipped oversized file ({stat_res.st_size} bytes): {rel_posix}"
                    )
                )
                continue

            if ext in BINARY_EXTENSIONS:
                result.skipped_file_count += 1
                continue

            if classification is None:
                result.skipped_file_count += 1
                if ext in _UNSUPPORTED_SOURCE_EXTS:
                    result.unsupported_source_file_count += 1
                    result.unsupported_source_extensions[ext] = (
                        result.unsupported_source_extensions.get(ext, 0) + 1
                    )
                continue

            if _is_binary_header(file_path):
                result.skipped_file_count += 1
                _record_excluded_relevant("binary_disguised")
                result.warnings.append(
                    redact_sensitive_text(f"Skipped binary file: {rel_posix}")
                )
                continue

            is_hidden = any(part.startswith(".") for part in rel_posix.split("/"))
            result.files.append(
                DiscoveredFile(
                    relative_path=rel_posix,
                    classification=classification,
                    size_bytes=stat_res.st_size,
                    is_hidden=is_hidden,
                )
            )

    return result


def read_source_file_safely(
    root_dir: Path,
    relative_path: str,
    *,
    max_bytes: int = 1024 * 1024,
) -> tuple[str, bool]:
    """Safely read a discovered relative file while enforcing symlinks, traversal, and size limits."""
    if not isinstance(relative_path, str) or not relative_path:
        raise FileReadLimitError("Source file relative path must not be empty.")
    if (
        relative_path.startswith("/")
        or "\\" in relative_path
        or ":" in relative_path
        or "\x00" in relative_path
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in relative_path)
    ):
        raise FileReadLimitError("Source file path contains unsafe characters.")

    segments = relative_path.split("/")
    for seg in segments:
        if not seg or seg in {".", ".."} or seg.endswith(".") or seg.endswith(" "):
            raise FileReadLimitError("Source file path contains unsafe path segments.")

    resolved_root = root_dir.resolve()
    cursor = resolved_root
    for seg in segments:
        cursor = cursor / seg
        if cursor.is_symlink():
            raise FileReadLimitError("Following symbolic links is forbidden.")

    resolved_file = cursor.resolve()
    if not resolved_file.is_relative_to(resolved_root):
        raise FileReadLimitError("Resolved source file path escapes repository workspace.")
    if not resolved_file.is_file():
        raise FileReadLimitError("Target path is not a regular file.")

    try:
        with open(resolved_file, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError as exc:
        raise FileReadLimitError("Unable to read target source file.") from exc

    if len(raw) > max_bytes:
        raise FileReadLimitError(
            f"Source file exceeds maximum allowed readable size ({max_bytes} bytes)."
        )
    if b"\x00" in raw[:8192]:
        raise FileReadLimitError("Binary files cannot be read as source text.")

    try:
        return raw.decode("utf-8-sig"), False
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace"), True
