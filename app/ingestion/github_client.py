"""Async HTTPX GitHub metadata and commit revision service with safe redirect enforcement."""

import ipaddress
import logging
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

import httpx

from app.core.config import Settings
from app.core.logging import redact_sensitive_text
from app.ingestion.exceptions import (
    GitHubAPIError,
    GitHubRateLimitError,
    PrivateRepositoryError,
    RepositoryNotFoundError,
    UnsafeRedirectError,
)
from app.ingestion.url_validator import validate_commit_sha, validate_github_repo_url
from app.schemas.repository import GitHubRepoMetadata, ValidatedGitHubRepo

logger = logging.getLogger(__name__)

TRUSTED_GITHUB_REDIRECT_HOSTS: frozenset[str] = frozenset(
    {
        "api.github.com",
        "codeload.github.com",
        "github.com",
        "objects.githubusercontent.com",
    }
)
_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_PERMITTED_HTTPS_PORTS: frozenset[int | None] = frozenset({None, 443})


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def validate_trusted_redirect_url(location: str, current_url: str) -> str:
    """Validate an HTTP redirect Location against HTTPS, port, and GitHub host allowlists."""
    raw_location = location.strip()
    if not raw_location:
        raise UnsafeRedirectError("Empty redirect Location header.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_location):
        raise UnsafeRedirectError("Redirect Location contains invalid characters.")
    if raw_location.startswith("//"):
        raise UnsafeRedirectError("Protocol-relative redirects are not permitted.")

    resolved = urljoin(current_url, raw_location) if raw_location.startswith("/") else raw_location
    parsed = urlsplit(resolved)

    if parsed.scheme.lower() != "https":
        raise UnsafeRedirectError("Redirect must use HTTPS.")
    if parsed.username or parsed.password:
        raise UnsafeRedirectError("Redirect URL must not contain credentials.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise UnsafeRedirectError("Redirect URL contains an invalid port.") from exc
    if port not in _PERMITTED_HTTPS_PORTS:
        raise UnsafeRedirectError("Redirect targets a non-standard port.")

    hostname = (parsed.hostname or "").lower()
    if not hostname or _is_ip_literal(hostname) or hostname not in TRUSTED_GITHUB_REDIRECT_HOSTS:
        raise UnsafeRedirectError("Redirect targets an untrusted host.")

    return resolved


def prepare_redirect_headers(
    headers: dict[str, str],
    current_url: str,
    next_url: str,
) -> dict[str, str]:
    """Strip sensitive authorization/cookie headers when redirecting across hosts."""
    current_host = (urlsplit(current_url).hostname or "").lower()
    next_host = (urlsplit(next_url).hostname or "").lower()
    next_headers = dict(headers)
    if next_host != current_host or next_host != "api.github.com":
        for sensitive in ("authorization", "cookie", "proxy-authorization"):
            for key in [k for k in next_headers if k.lower() == sensitive]:
                del next_headers[key]
    return next_headers


def _validate_branch_ref(ref: str) -> str:
    cleaned = ref.strip()
    if (
        not cleaned
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned)
        or ".." in cleaned
        or cleaned.startswith("/")
        or cleaned.endswith("/")
    ):
        raise GitHubAPIError("GitHub returned an invalid default branch name.")
    return cleaned


class GitHubIngestionClient:
    """Asynchronous GitHub API client restricted to validated repository endpoints."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(settings.network_timeout_seconds),
            follow_redirects=False,
            verify=True,
            trust_env=settings.http_trust_env,
            transport=transport,
        )

    async def __aenter__(self) -> "GitHubIngestionClient":
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the underlying HTTPX client."""
        await self._client.aclose()

    @property
    def http_client(self) -> httpx.AsyncClient:
        """Expose underlying configured HTTPX client for trusted streaming downloads."""
        return self._client

    def build_api_headers(self, *, accept: str = "application/vnd.github+json") -> dict[str, str]:
        """Build GitHub API headers including optional server-side token."""
        headers = {
            "Accept": accept,
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "VibeGuard-Static-Analysis/0.1.0",
        }
        if self._settings.github_token:
            headers["Authorization"] = f"Bearer {self._settings.github_token}"
        return headers

    async def _get_with_safe_redirects(
        self,
        url: str,
        headers: dict[str, str],
        *,
        max_hops: int = 3,
    ) -> httpx.Response:
        current_url = url
        current_headers = dict(headers)

        for _ in range(max_hops + 1):
            try:
                response = await self._client.get(current_url, headers=current_headers)
            except httpx.TimeoutException as exc:
                raise GitHubAPIError("GitHub API request timed out.") from exc
            except httpx.HTTPError as exc:
                logger.warning("GitHub HTTP error: %s", redact_sensitive_text(str(exc)))
                raise GitHubAPIError("GitHub network request failed.") from exc

            if response.status_code in _REDIRECT_STATUS_CODES:
                location = response.headers.get("location", "")
                await response.aclose()
                next_url = validate_trusted_redirect_url(location, current_url)
                current_headers = prepare_redirect_headers(current_headers, current_url, next_url)
                current_url = next_url
                continue

            return response

        raise UnsafeRedirectError("Exceeded maximum permitted redirect hops.")

    def _raise_for_status(self, response: httpx.Response, repo: ValidatedGitHubRepo) -> None:
        status_code = response.status_code
        if status_code < 400:
            return

        if status_code == 404:
            raise RepositoryNotFoundError(
                f"Repository '{repo.full_name}' or its target revision was not found."
            )
        if status_code == 401:
            raise GitHubAPIError("GitHub API authentication failed.")
        if status_code in (403, 429):
            remaining = response.headers.get("x-ratelimit-remaining", "")
            body_preview = redact_sensitive_text(response.text[:300]).lower()
            if status_code == 429 or remaining == "0" or "rate limit" in body_preview:
                raise GitHubRateLimitError(
                    "GitHub API rate limit exceeded. Configure GITHUB_TOKEN or retry later."
                )
            raise PrivateRepositoryError(
                f"Repository '{repo.full_name}' is private or inaccessible."
            )

        raise GitHubAPIError(f"GitHub API request failed with status {status_code}.")

    async def fetch_metadata(self, repo: ValidatedGitHubRepo) -> GitHubRepoMetadata:
        """Retrieve repository metadata and resolve default branch to a commit SHA."""
        validated = validate_github_repo_url(repo.normalized_url)
        api_url = f"https://api.github.com/repos/{validated.owner}/{validated.repo}"

        response = await self._get_with_safe_redirects(api_url, self.build_api_headers())
        self._raise_for_status(response, validated)

        try:
            payload: Any = response.json()
        except ValueError as exc:
            raise GitHubAPIError("GitHub API returned invalid JSON metadata.") from exc

        if not isinstance(payload, dict):
            raise GitHubAPIError("GitHub API returned unexpected metadata structure.")

        if payload.get("private") is True:
            raise PrivateRepositoryError(
                f"Repository '{validated.full_name}' is private and unsupported."
            )

        default_branch_raw = payload.get("default_branch")
        if not isinstance(default_branch_raw, str):
            raise GitHubAPIError("GitHub API metadata is missing default_branch.")
        default_branch = _validate_branch_ref(default_branch_raw)

        commit_sha = await self.resolve_commit_sha(validated, default_branch)

        owner_info = payload.get("owner")
        owner_login = (
            owner_info.get("login")
            if isinstance(owner_info, dict) and isinstance(owner_info.get("login"), str)
            else validated.owner
        )
        repo_name = payload.get("name") if isinstance(payload.get("name"), str) else validated.repo
        full_name = (
            payload.get("full_name")
            if isinstance(payload.get("full_name"), str)
            else f"{owner_login}/{repo_name}"
        )
        description = payload.get("description")
        if description is not None and not isinstance(description, str):
            description = None
        size_raw = payload.get("size", 0)
        size_kb = size_raw if isinstance(size_raw, int) and size_raw >= 0 else 0
        language = payload.get("language")
        if language is not None and not isinstance(language, str):
            language = None

        return GitHubRepoMetadata(
            owner=owner_login,
            repo=repo_name,
            full_name=full_name,
            description=description,
            default_branch=default_branch,
            size_kb=size_kb,
            language=language,
            is_private=False,
            commit_sha=commit_sha,
        )

    async def resolve_commit_sha(self, repo: ValidatedGitHubRepo, ref: str) -> str:
        """Resolve a branch or ref on a validated repository to a 40-char commit SHA."""
        validated = validate_github_repo_url(repo.normalized_url)
        safe_ref = _validate_branch_ref(ref)
        encoded_ref = quote(safe_ref, safe="")
        commit_url = (
            f"https://api.github.com/repos/{validated.owner}/{validated.repo}/commits/{encoded_ref}"
        )

        response = await self._get_with_safe_redirects(commit_url, self.build_api_headers())
        self._raise_for_status(response, validated)

        try:
            payload: Any = response.json()
        except ValueError as exc:
            raise GitHubAPIError("GitHub commit endpoint returned invalid JSON.") from exc

        if not isinstance(payload, dict) or not isinstance(payload.get("sha"), str):
            raise GitHubAPIError("GitHub commit response is missing commit SHA.")

        try:
            return validate_commit_sha(payload["sha"])
        except Exception as exc:
            raise GitHubAPIError("GitHub returned a malformed commit SHA.") from exc
