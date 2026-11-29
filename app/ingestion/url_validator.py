"""GitHub repository URL and commit SHA validation wrappers for ingestion."""

from app.ingestion.exceptions import InvalidRepositoryURLError
from app.schemas.repository import (
    ValidatedGitHubRepo,
    validate_commit_sha as _validate_commit_sha,
    validate_github_repo_url as _validate_github_repo_url,
)


def validate_github_repo_url(raw_url: str) -> ValidatedGitHubRepo:
    """Validate and normalize a GitHub URL, raising InvalidRepositoryURLError on failure."""
    try:
        return _validate_github_repo_url(raw_url)
    except ValueError as exc:
        raise InvalidRepositoryURLError(str(exc)) from exc


def validate_commit_sha(commit_sha: str) -> str:
    """Validate a 40-char hexadecimal commit SHA, raising InvalidRepositoryURLError on failure."""
    try:
        return _validate_commit_sha(commit_sha)
    except ValueError as exc:
        raise InvalidRepositoryURLError(str(exc)) from exc
