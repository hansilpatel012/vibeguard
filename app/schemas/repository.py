"""Pydantic models and canonical GitHub URL validation for repository ingestion."""

from enum import Enum
import re
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.logging import redact_sensitive_text

_GITHUB_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def validate_commit_sha(commit_sha: str) -> str:
    """Validate and normalize a 40-character hexadecimal Git commit SHA."""
    cleaned = commit_sha.strip()
    if not _COMMIT_SHA_RE.match(cleaned):
        raise ValueError("Commit SHA must be a 40-character hexadecimal string.")
    return cleaned.lower()


def validate_github_repo_url(raw_url: str) -> "ValidatedGitHubRepo":
    """Validate and normalize a public HTTPS github.com/<owner>/<repo> URL."""
    if not isinstance(raw_url, str):
        raise ValueError("Repository URL must be a string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("Repository URL must not be empty.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("Repository URL contains invalid whitespace or control characters.")
    if "%" in cleaned or "\\" in cleaned or "@" in cleaned:
        raise ValueError("Repository URL contains unsupported characters.")

    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https":
        raise ValueError("Only https://github.com/<owner>/<repo> URLs are supported.")
    if parsed.username or parsed.password:
        raise ValueError("Repository URL must not contain embedded credentials.")
    if parsed.hostname is None or parsed.hostname.lower() != "github.com" or parsed.port is not None:
        raise ValueError("Only github.com repository URLs are allowed.")
    if parsed.query or parsed.fragment:
        raise ValueError("Repository URL must not include query parameters or fragments.")

    path = parsed.path.strip("/")
    segments = [seg for seg in path.split("/") if seg]
    if len(segments) != 2:
        raise ValueError("Repository URL must target https://github.com/<owner>/<repo>.")

    owner, repo = segments
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not repo or repo in {".", ".."} or owner in {".", ".."}:
        raise ValueError("Invalid GitHub owner or repository name.")
    if "--" in owner or not _GITHUB_OWNER_RE.match(owner):
        raise ValueError("Invalid GitHub owner name.")
    if repo.endswith(".") or not _GITHUB_REPO_RE.match(repo):
        raise ValueError("Invalid GitHub repository name.")

    return ValidatedGitHubRepo(
        owner=owner,
        repo=repo,
        full_name=f"{owner}/{repo}",
        normalized_url=f"https://github.com/{owner}/{repo}",
        api_repo_url=f"https://api.github.com/repos/{owner}/{repo}",
    )


class ValidatedGitHubRepo(BaseModel):
    """Canonical validated GitHub repository identifier."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    owner: str
    repo: str
    full_name: str
    normalized_url: str
    api_repo_url: str


class GitHubRepoMetadata(BaseModel):
    """Metadata retrieved from GitHub API for a validated public repository."""

    model_config = ConfigDict(extra="forbid")

    owner: str = Field(..., min_length=1)
    repo: str = Field(..., min_length=1)
    full_name: str = Field(..., min_length=1)
    description: str | None = None
    default_branch: str = Field(..., min_length=1)
    size_kb: int = Field(..., ge=0)
    language: str | None = None
    is_private: bool
    commit_sha: str

    @field_validator("description", mode="after")
    @classmethod
    def _sanitize_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return redact_sensitive_text(value)

    @field_validator("commit_sha")
    @classmethod
    def _validate_sha(cls, value: str) -> str:
        return validate_commit_sha(value)


class FileClassification(str, Enum):
    """Static analysis file classifications produced during repository discovery."""

    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    DEPENDENCY_MANIFEST = "dependency_manifest"
    ENV_CONFIG = "env_config"
    AI_CONFIG = "ai_config"
    CONFIG_DATA = "config_data"


class DiscoveredFile(BaseModel):
    """Relative file metadata for downstream static scanners (no absolute local paths)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    relative_path: str = Field(..., min_length=1)
    classification: FileClassification
    size_bytes: int = Field(..., ge=0)
    is_hidden: bool

    @field_validator("relative_path")
    @classmethod
    def _validate_relative_path(cls, value: str) -> str:
        if value.startswith("/") or "\\" in value or ":" in value or ".." in value.split("/"):
            raise ValueError("DiscoveredFile.relative_path must be a safe relative POSIX path.")
        return value


class RepositoryManifest(BaseModel):
    """Structured Phase 3 ingestion output passed to future scanner modules."""

    model_config = ConfigDict(extra="forbid")

    metadata: GitHubRepoMetadata
    commit_sha: str
    downloaded_bytes: int = Field(..., ge=0)
    extracted_bytes: int = Field(..., ge=0)
    total_files: int = Field(..., ge=0)
    eligible_file_count: int = Field(..., ge=0)
    skipped_file_count: int = Field(..., ge=0)
    excluded_relevant_by_type: dict[str, int] = Field(default_factory=dict)
    excluded_relevant_reasons: dict[str, int] = Field(default_factory=dict)
    unsupported_source_file_count: int = Field(default=0, ge=0)
    unsupported_source_extensions: dict[str, int] = Field(default_factory=dict)
    dependency_manifests: list[str] = Field(default_factory=list)
    ai_config_files: list[str] = Field(default_factory=list)
    files: list[DiscoveredFile] = Field(default_factory=list)
    ingestion_duration_seconds: float = Field(..., ge=0.0)
    warnings: list[str] = Field(default_factory=list)

    @field_validator("commit_sha")
    @classmethod
    def _validate_sha(cls, value: str) -> str:
        return validate_commit_sha(value)

    @field_validator("warnings", mode="after")
    @classmethod
    def _sanitize_warnings(cls, values: list[str]) -> list[str]:
        return [redact_sensitive_text(item) for item in values]
