"""Hardened ZIP archive extraction protecting against traversal, bombs, symlinks, and Windows hazards."""

from dataclasses import dataclass
from pathlib import Path
import threading
import zipfile
import zlib

from app.ingestion.exceptions import IngestionTimeoutError, UnsafeArchiveError

_S_IFMT = 0o170000
_S_IFLNK = 0o120000
_S_IFREG = 0o100000
_S_IFDIR = 0o040000
_EXTRACT_CHUNK_BYTES = 65536

_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


@dataclass(frozen=True)
class ExtractionStats:
    """Actual extraction metrics enforced during decompression."""

    extracted_bytes: int
    total_entries: int
    extracted_files: int


def _validate_segment(segment: str) -> None:
    if not segment or segment in {".", ".."}:
        raise UnsafeArchiveError("ZIP archive contains unsafe relative path segments.")
    if ":" in segment:
        raise UnsafeArchiveError("ZIP archive contains drive letter or alternate data stream syntax.")
    if segment.endswith(".") or segment.endswith(" "):
        raise UnsafeArchiveError("ZIP archive contains trailing dot or space filename hazard.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in segment):
        raise UnsafeArchiveError("ZIP archive contains control characters in entry path.")
    stem = segment.split(".", 1)[0].upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        raise UnsafeArchiveError("ZIP archive contains Windows reserved device filename.")


def _validate_and_split_entry(info: zipfile.ZipInfo) -> tuple[bool, list[str]]:
    if info.flag_bits & 0x1:
        raise UnsafeArchiveError("Encrypted ZIP archives are not supported.")

    unix_mode = (info.external_attr >> 16) & _S_IFMT
    if unix_mode == _S_IFLNK:
        raise UnsafeArchiveError("Symbolic links inside ZIP archives are forbidden.")
    if unix_mode not in (0, _S_IFREG, _S_IFDIR):
        raise UnsafeArchiveError("Special filesystem entries inside ZIP archives are forbidden.")

    raw_name = info.filename
    if not raw_name or "\x00" in raw_name:
        raise UnsafeArchiveError("ZIP archive contains empty or NUL-byte entry name.")
    if raw_name.startswith("/") or raw_name.startswith("\\"):
        raise UnsafeArchiveError("Absolute paths inside ZIP archives are forbidden.")
    if raw_name.startswith("//") or raw_name.startswith("\\\\"):
        raise UnsafeArchiveError("UNC paths inside ZIP archives are forbidden.")
    if len(raw_name) >= 2 and raw_name[1] == ":":
        raise UnsafeArchiveError("Windows drive paths inside ZIP archives are forbidden.")

    normalized = raw_name.replace("\\", "/")
    is_dir = info.is_dir() or normalized.endswith("/")
    if unix_mode == _S_IFDIR and not is_dir:
        is_dir = True
    if is_dir and unix_mode == _S_IFREG:
        raise UnsafeArchiveError("ZIP entry metadata conflicts between file and directory.")

    trimmed = normalized.rstrip("/")
    if not trimmed:
        return True, []

    segments = trimmed.split("/")
    for seg in segments:
        _validate_segment(seg)

    return is_dir, segments


def _detect_single_wrapper_root(parsed_entries: list[tuple[zipfile.ZipInfo, bool, list[str]]]) -> str | None:
    non_empty = [segments for _info, _is_dir, segments in parsed_entries if segments]
    if not non_empty:
        return None
    first = non_empty[0][0]
    if all(segs[0] == first for segs in non_empty) and any(len(segs) >= 2 for segs in non_empty):
        return first
    return None


def extract_archive_safely(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_extracted_bytes: int,
    max_archive_entries: int,
    cancel_event: threading.Event | None = None,
) -> ExtractionStats:
    """Safely extract a ZIP archive entry-by-entry without calling extractall()."""
    if not zip_path.is_file():
        raise UnsafeArchiveError("Repository archive file does not exist.")

    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_root = dest_dir.resolve()

    try:
        zf_ctx = zipfile.ZipFile(zip_path, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise UnsafeArchiveError("Repository archive is malformed or unreadable.") from exc

    with zf_ctx as zf:
        infos = zf.infolist()
        if len(infos) > max_archive_entries:
            raise UnsafeArchiveError(
                f"Archive contains {len(infos)} entries, exceeding limit of {max_archive_entries}."
            )

        parsed_entries: list[tuple[zipfile.ZipInfo, bool, list[str]]] = []
        for info in infos:
            if cancel_event is not None and cancel_event.is_set():
                raise IngestionTimeoutError("Repository extraction was cancelled.")
            is_dir, segments = _validate_and_split_entry(info)
            parsed_entries.append((info, is_dir, segments))

        wrapper_root = _detect_single_wrapper_root(parsed_entries)

        seen_files_lower: set[str] = set()
        seen_dirs_lower: set[str] = set()
        cumulative_bytes = 0
        extracted_files = 0

        for info, is_dir, segments in parsed_entries:
            if cancel_event is not None and cancel_event.is_set():
                raise IngestionTimeoutError("Repository extraction was cancelled.")

            rel_segments = segments[1:] if wrapper_root and segments else segments
            if not rel_segments:
                continue

            for seg in rel_segments:
                _validate_segment(seg)

            # Check parent directories for file-vs-directory conflicts
            for idx in range(1, len(rel_segments)):
                parent_lower = "/".join(rel_segments[:idx]).lower()
                if parent_lower in seen_files_lower:
                    raise UnsafeArchiveError("Archive contains a file-versus-directory path conflict.")
                seen_dirs_lower.add(parent_lower)

            rel_posix = "/".join(rel_segments)
            rel_lower = rel_posix.lower()

            if is_dir:
                if rel_lower in seen_files_lower:
                    raise UnsafeArchiveError("Archive contains a file-versus-directory path conflict.")
                seen_dirs_lower.add(rel_lower)
                target_dir = (resolved_root / Path(*rel_segments)).resolve()
                if not target_dir.is_relative_to(resolved_root):
                    raise UnsafeArchiveError("Resolved directory escapes extraction workspace.")
                target_dir.mkdir(parents=True, exist_ok=True)
                continue

            if rel_lower in seen_files_lower:
                raise UnsafeArchiveError(
                    "Archive contains duplicate or case-conflicting file paths."
                )
            if rel_lower in seen_dirs_lower:
                raise UnsafeArchiveError("Archive contains a file-versus-directory path conflict.")
            seen_files_lower.add(rel_lower)

            target_file = (resolved_root / Path(*rel_segments)).resolve()
            if not target_file.is_relative_to(resolved_root):
                raise UnsafeArchiveError("Resolved file escapes extraction workspace.")
            target_file.parent.mkdir(parents=True, exist_ok=True)

            try:
                with zf.open(info, "r") as src, open(target_file, "wb") as dst:
                    while True:
                        if cancel_event is not None and cancel_event.is_set():
                            raise IngestionTimeoutError("Repository extraction was cancelled.")
                        chunk = src.read(_EXTRACT_CHUNK_BYTES)
                        if not chunk:
                            break
                        cumulative_bytes += len(chunk)
                        if cumulative_bytes > max_extracted_bytes:
                            raise UnsafeArchiveError(
                                "Archive decompressed size exceeded maximum allowed limit."
                            )
                        dst.write(chunk)
            except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, OSError) as exc:
                raise UnsafeArchiveError("ZIP entry failed integrity verification.") from exc

            extracted_files += 1

    return ExtractionStats(
        extracted_bytes=cumulative_bytes,
        total_entries=len(infos),
        extracted_files=extracted_files,
    )
