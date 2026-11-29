"""Async HTTPX PyPI & OSV registry client with request budgets, streaming limits, and caching."""

import asyncio
import ipaddress
import json
import logging
import time
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

import httpx

from app.core.config import Settings
from app.core.logging import redact_sensitive_text
from app.scanners.package.models import OSVBatchOutcome, PyPIVerificationResult, RegistryCheckStatus

logger = logging.getLogger(__name__)

TRUSTED_REGISTRY_HOSTS: frozenset[str] = frozenset(
    {
        "pypi.org",
        "files.pythonhosted.org",
        "api.osv.dev",
    }
)
_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_TRANSIENT_STATUS_CODES: frozenset[int] = frozenset({500, 502, 503, 504})
_OSV_BATCH_CHUNK_SIZE = 250


def _validate_trusted_url(url: str) -> str | None:
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return None
    if parsed.scheme.lower() != "https" or parsed.username or parsed.password:
        return None
    try:
        if parsed.port not in (None, 443):
            return None
    except ValueError:
        return None
    host = (parsed.hostname or "").lower()
    if not host or host not in TRUSTED_REGISTRY_HOSTS:
        return None
    try:
        ipaddress.ip_address(host.strip("[]"))
        return None
    except ValueError:
        pass
    return url.strip()


class PackageRegistryClient:
    """Bounded, cached asynchronous client for public PyPI and OSV APIs."""

    def __init__(
        self,
        settings: Settings,
        *,
        deadline_monotonic: float,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._deadline = deadline_monotonic
        self._max_requests = settings.package_scanner_max_requests
        self._max_response_bytes = settings.package_scanner_max_response_bytes
        self._max_retries = settings.package_scanner_http_retries
        self._requests_used = 0
        self._budget_lock = asyncio.Lock()
        self._net_semaphore = asyncio.Semaphore(4)
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(settings.network_timeout_seconds),
            follow_redirects=False,
            verify=True,
            trust_env=settings.http_trust_env,
            transport=transport,
        )
        self._pypi_pkg_cache: dict[str, PyPIVerificationResult] = {}
        self._pypi_rel_cache: dict[tuple[str, str], PyPIVerificationResult] = {}
        self._osv_vuln_cache: dict[str, dict[str, Any] | None] = {}

    async def __aenter__(self) -> "PackageRegistryClient":
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    @property
    def requests_used(self) -> int:
        return self._requests_used

    def _remaining_seconds(self) -> float:
        return self._deadline - time.monotonic()

    async def _consume_request_budget(self) -> bool:
        async with self._budget_lock:
            if self._requests_used >= self._max_requests or self._remaining_seconds() <= 0.05:
                return False
            self._requests_used += 1
            return True

    async def _request_json(
        self,
        method: str,
        initial_url: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any] | list[Any] | None, str]:
        """Execute a bounded, streamed HTTPS request returning (status_code, json_payload, err_tag)."""
        validated_url = _validate_trusted_url(initial_url)
        if validated_url is None:
            return 0, None, "invalid_response"

        attempts_allowed = 1 + self._max_retries
        last_tag = "network_error"

        for attempt in range(attempts_allowed):
            current_url = validated_url
            for _hop in range(3):
                if not await self._consume_request_budget():
                    return 0, None, "budget_exceeded"

                remaining = self._remaining_seconds()
                if remaining <= 0.05:
                    return 0, None, "budget_exceeded"

                per_req_timeout = min(float(self._settings.network_timeout_seconds), remaining)
                headers = {
                    "Accept": "application/json",
                    "User-Agent": "VibeGuard-PackageScanner/1.0",
                }

                try:
                    async with self._net_semaphore:
                        async with self._client.stream(
                            method,
                            current_url,
                            headers=headers,
                            json=json_body if _hop == 0 else None,
                            timeout=httpx.Timeout(per_req_timeout),
                        ) as response:
                            if response.status_code in _REDIRECT_STATUS_CODES:
                                loc = response.headers.get("location", "").strip()
                                next_url = (
                                    urljoin(current_url, loc) if loc.startswith("/") else loc
                                )
                                safe_next = _validate_trusted_url(next_url)
                                if safe_next is None:
                                    return 0, None, "network_error"
                                current_url = safe_next
                                continue

                            status_code = response.status_code
                            if status_code == 429 or (
                                status_code == 403
                                and response.headers.get("x-ratelimit-remaining") == "0"
                            ):
                                return status_code, None, "rate_limited"

                            if status_code in _TRANSIENT_STATUS_CODES:
                                last_tag = "network_error"
                                break

                            if status_code == 404:
                                return 404, None, "not_found"

                            if status_code >= 400:
                                return status_code, None, "network_error"

                            raw_len = response.headers.get("content-length")
                            if raw_len is not None:
                                try:
                                    if int(raw_len) > self._max_response_bytes:
                                        return status_code, None, "oversized_response"
                                except ValueError:
                                    pass

                            if method == "HEAD":
                                return status_code, {}, "ok"

                            buf = bytearray()
                            async for chunk in response.aiter_bytes(chunk_size=32768):
                                buf.extend(chunk)
                                if len(buf) > self._max_response_bytes:
                                    return status_code, None, "oversized_response"

                            try:
                                parsed = json.loads(buf.decode("utf-8"))
                            except (UnicodeDecodeError, ValueError):
                                return status_code, None, "invalid_response"

                            if not isinstance(parsed, (dict, list)):
                                return status_code, None, "invalid_response"

                            return status_code, parsed, "ok"
                except httpx.TimeoutException:
                    last_tag = "network_error"
                    break
                except httpx.HTTPError as exc:
                    logger.warning(
                        "Package registry HTTP error: %s", redact_sensitive_text(str(exc))
                    )
                    last_tag = "network_error"
                    break
            else:
                return 0, None, "network_error"

            if attempt + 1 >= attempts_allowed:
                return 0, None, last_tag

        return 0, None, last_tag

    async def verify_pypi_package(
        self, canonical_name: str, exact_version: str | None
    ) -> PyPIVerificationResult:
        """Verify package and (if pinned) exact release existence on public PyPI."""
        if exact_version is not None:
            cache_key = (canonical_name, exact_version)
            if cache_key in self._pypi_rel_cache:
                return self._pypi_rel_cache[cache_key]

            ver_url = (
                f"https://pypi.org/pypi/{quote(canonical_name, safe='')}/"
                f"{quote(exact_version, safe='')}/json"
            )
            status, payload, tag = await self._request_json("GET", ver_url)
            if tag == "ok" and isinstance(payload, dict) and isinstance(payload.get("info"), dict):
                pkg_info = payload["info"]
                res = PyPIVerificationResult(
                    canonical_name=canonical_name,
                    exact_version=exact_version,
                    status=RegistryCheckStatus.VERIFIED,
                    release_count=1,
                    has_summary=bool(pkg_info.get("summary")),
                )
                self._pypi_rel_cache[cache_key] = res
                return res
            if tag != "not_found":
                mapped = self._map_error_tag(tag)
                res = PyPIVerificationResult(
                    canonical_name=canonical_name,
                    exact_version=exact_version,
                    status=mapped,
                )
                self._pypi_rel_cache[cache_key] = res
                return res

            # Version endpoint returned 404: check package root to distinguish missing pkg vs missing release
            pkg_res = await self._verify_pypi_root(canonical_name)
            if pkg_res.status == RegistryCheckStatus.VERIFIED:
                res = PyPIVerificationResult(
                    canonical_name=canonical_name,
                    exact_version=exact_version,
                    status=RegistryCheckStatus.NOT_FOUND_RELEASE,
                    release_count=pkg_res.release_count,
                    has_summary=pkg_res.has_summary,
                )
            else:
                res = PyPIVerificationResult(
                    canonical_name=canonical_name,
                    exact_version=exact_version,
                    status=pkg_res.status,
                )
            self._pypi_rel_cache[cache_key] = res
            return res

        return await self._verify_pypi_root(canonical_name)

    async def _verify_pypi_root(self, canonical_name: str) -> PyPIVerificationResult:
        if canonical_name in self._pypi_pkg_cache:
            return self._pypi_pkg_cache[canonical_name]

        url = f"https://pypi.org/pypi/{quote(canonical_name, safe='')}/json"
        _status, payload, tag = await self._request_json("GET", url)
        if tag == "oversized_response":
            # Large legitimate packages (e.g. numpy) can exceed 2 MB JSON; verify existence via 0-body HEAD
            head_status, _head_payload, head_tag = await self._request_json("HEAD", url)
            if head_tag == "ok" and head_status == 200:
                res = PyPIVerificationResult(
                    canonical_name=canonical_name,
                    exact_version=None,
                    status=RegistryCheckStatus.VERIFIED,
                    release_count=100,
                    has_summary=True,
                )
                self._pypi_pkg_cache[canonical_name] = res
                return res
            if head_tag == "not_found":
                tag = "not_found"
            else:
                tag = head_tag
        if tag == "not_found":
            res = PyPIVerificationResult(
                canonical_name=canonical_name,
                exact_version=None,
                status=RegistryCheckStatus.NOT_FOUND_PACKAGE,
            )
            self._pypi_pkg_cache[canonical_name] = res
            return res
        if tag != "ok" or not isinstance(payload, dict) or not isinstance(payload.get("info"), dict):
            res = PyPIVerificationResult(
                canonical_name=canonical_name,
                exact_version=None,
                status=self._map_error_tag(tag),
            )
            self._pypi_pkg_cache[canonical_name] = res
            return res

        releases = payload.get("releases")
        release_count = len(releases) if isinstance(releases, dict) else 0
        res = PyPIVerificationResult(
            canonical_name=canonical_name,
            exact_version=None,
            status=RegistryCheckStatus.VERIFIED,
            release_count=release_count,
            has_summary=bool(payload["info"].get("summary")),
        )
        self._pypi_pkg_cache[canonical_name] = res
        return res

    async def query_osv_batch(
        self, queries: list[tuple[str, str, str]]
    ) -> OSVBatchOutcome:
        """Query OSV /v1/querybatch in bounded chunks and hydrate returned advisories."""
        outcome = OSVBatchOutcome()
        if not queries:
            return outcome

        for offset in range(0, len(queries), _OSV_BATCH_CHUNK_SIZE):
            chunk = queries[offset : offset + _OSV_BATCH_CHUNK_SIZE]
            payload = {
                "queries": [
                    {
                        "package": {"name": name, "ecosystem": ecosystem},
                        "version": version,
                    }
                    for ecosystem, name, version in chunk
                ]
            }

            _status, data, tag = await self._request_json(
                "POST",
                "https://api.osv.dev/v1/querybatch",
                json_body=payload,
            )

            if tag != "ok":
                outcome.incomplete_queries += len(chunk)
                self._record_osv_error_tag(outcome, tag, len(chunk))
                continue

            if (
                not isinstance(data, dict)
                or not isinstance(data.get("results"), list)
                or len(data["results"]) != len(chunk)
            ):
                outcome.incomplete_queries += len(chunk)
                outcome.invalid_responses += 1
                outcome.warnings.append(
                    "OSV batch response structure or result count did not match submitted queries."
                )
                continue

            results = data["results"]
            for local_idx, entry in enumerate(results):
                global_idx = offset + local_idx
                if not isinstance(entry, dict):
                    outcome.incomplete_queries += 1
                    outcome.invalid_responses += 1
                    continue

                raw_vulns = entry.get("vulns")
                if raw_vulns is None:
                    raw_vulns = []
                if not isinstance(raw_vulns, list):
                    outcome.incomplete_queries += 1
                    outcome.invalid_responses += 1
                    continue

                outcome.successful_queries += 1
                hydrated_list: list[dict[str, Any]] = []
                for vuln in raw_vulns:
                    if not isinstance(vuln, dict):
                        continue
                    hydrated = await self._hydrate_vuln_if_needed(vuln, outcome)
                    hydrated_list.append(hydrated)
                outcome.advisories_by_query_index[global_idx] = hydrated_list

        return outcome

    async def _hydrate_vuln_if_needed(
        self, vuln: dict[str, Any], outcome: OSVBatchOutcome
    ) -> dict[str, Any]:
        vuln_id = vuln.get("id")
        if not isinstance(vuln_id, str) or not vuln_id.strip():
            return vuln
        clean_id = vuln_id.strip()

        # Already carries full advisory details (e.g., direct full fixture or non-minimal response)
        if any(k in vuln for k in ("severity", "database_specific", "aliases", "withdrawn")):
            return vuln

        if clean_id in self._osv_vuln_cache:
            cached = self._osv_vuln_cache[clean_id]
            return cached if cached is not None else vuln

        if "/" in clean_id or "\\" in clean_id or ".." in clean_id:
            return vuln

        url = f"https://api.osv.dev/v1/vulns/{quote(clean_id, safe='')}"
        _status, full_vuln, tag = await self._request_json("GET", url)
        if tag == "ok" and isinstance(full_vuln, dict):
            self._osv_vuln_cache[clean_id] = full_vuln
            return full_vuln

        self._osv_vuln_cache[clean_id] = None
        outcome.hydration_incomplete += 1
        return vuln

    @staticmethod
    def _map_error_tag(tag: str) -> RegistryCheckStatus:
        return {
            "rate_limited": RegistryCheckStatus.RATE_LIMITED,
            "invalid_response": RegistryCheckStatus.INVALID_RESPONSE,
            "oversized_response": RegistryCheckStatus.INVALID_RESPONSE,
            "budget_exceeded": RegistryCheckStatus.BUDGET_EXCEEDED,
        }.get(tag, RegistryCheckStatus.NETWORK_ERROR)

    @staticmethod
    def _record_osv_error_tag(outcome: OSVBatchOutcome, tag: str, count: int) -> None:
        if tag == "rate_limited":
            outcome.rate_limited += count
            outcome.warnings.append("OSV API rate limit reached during vulnerability check.")
        elif tag in {"invalid_response", "oversized_response"}:
            outcome.invalid_responses += count
            outcome.warnings.append("OSV API returned an invalid or oversized response.")
        elif tag == "budget_exceeded":
            outcome.budget_exceeded += count
            outcome.warnings.append("OSV check stopped due to scanner request or time budget.")
        else:
            outcome.network_failures += count
            outcome.warnings.append("OSV API network failure prevented complete vulnerability checks.")
