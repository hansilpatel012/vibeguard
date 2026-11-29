"""Supabase Auth JWT verification and Fail-Closed FastAPI authentication dependencies."""

import asyncio
from dataclasses import dataclass
import json
import logging
import time
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import Depends, Request
import httpx
import jwt
from jwt.exceptions import InvalidTokenError

from app.core.config import Settings, get_settings
from app.core.exceptions import AuthenticationError, AuthenticationUnavailableError
from app.core.logging import redact_sensitive_text

logger = logging.getLogger(__name__)

_ASYMMETRIC_ALGS: frozenset[str] = frozenset({"ES256", "RS256"})
_FORBIDDEN_HEADER_FIELDS: frozenset[str] = frozenset({"jku", "x5u", "jwk"})
_ALLOWED_AUTHENTICATED_ROLES: frozenset[str] = frozenset({"authenticated"})


@dataclass(frozen=True)
class AuthenticatedUser:
    """Verified authenticated caller identity derived from trusted JWT claims."""

    user_id: UUID
    role: str
    auth_method: str


class SupabaseJWTVerifier:
    """Verifies Supabase Auth Bearer JWTs using JWKS (ES256/RS256) or explicit HS256 secret."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport
        self._jwks_lock = asyncio.Lock()
        self._jwks_keys_by_kid: dict[str, tuple[Any, str]] = {}
        self._jwks_expires_at: float = 0.0
        self._last_unknown_kid_refresh_at: float = 0.0

    def _validate_trusted_jwks_url(self, raw_url: str) -> str:
        parsed = urlsplit(raw_url.strip())
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            raise AuthenticationUnavailableError("Trusted JWKS endpoint must use HTTPS.")
        if parsed.username or parsed.password:
            raise AuthenticationUnavailableError("JWKS endpoint must not contain credentials.")
        if self._settings.supabase_url:
            sb_host = urlsplit(self._settings.supabase_url.strip()).hostname
            jwks_host = parsed.hostname
            if sb_host and jwks_host and jwks_host.lower() != sb_host.lower():
                raise AuthenticationUnavailableError(
                    "Configured JWKS host does not match configured Supabase host."
                )
        return raw_url.strip()

    @staticmethod
    def _extract_key_and_kty(jwk_dict: dict[str, Any]) -> tuple[Any, str] | None:
        kty = str(jwk_dict.get("kty", "") or "").upper()
        if kty not in {"EC", "RSA"}:
            return None
        try:
            py_jwk = jwt.PyJWK.from_dict(jwk_dict)
        except Exception:
            return None
        return py_jwk.key, kty

    async def _fetch_jwks(self, jwks_url: str) -> dict[str, tuple[Any, str]]:
        validated_url = self._validate_trusted_jwks_url(jwks_url)
        timeout = httpx.Timeout(float(self._settings.auth_jwks_timeout_seconds))
        max_bytes = self._settings.auth_jwks_max_response_bytes

        try:
            async with httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                verify=True,
                trust_env=self._settings.http_trust_env,
                transport=self._transport,
            ) as client:
                async with client.stream(
                    "GET",
                    validated_url,
                    headers={"Accept": "application/json"},
                ) as response:
                    if response.status_code != 200:
                        raise AuthenticationUnavailableError(
                            "Authentication JWKS provider returned an unexpected status."
                        )
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in response.aiter_bytes():
                        total += len(chunk)
                        if total > max_bytes:
                            raise AuthenticationUnavailableError(
                                "Authentication JWKS payload exceeded maximum allowed size."
                            )
                        chunks.append(chunk)
        except AuthenticationUnavailableError:
            raise
        except httpx.HTTPError as exc:
            logger.warning("JWKS fetch failed: %s", redact_sensitive_text(str(exc)))
            raise AuthenticationUnavailableError() from exc

        try:
            payload = json.loads(b"".join(chunks).decode("utf-8"))
        except Exception as exc:
            raise AuthenticationUnavailableError("Invalid JWKS response format.") from exc

        raw_keys = payload.get("keys") if isinstance(payload, dict) else None
        if not isinstance(raw_keys, list):
            raise AuthenticationUnavailableError("JWKS response is missing a valid keys array.")

        parsed_keys: dict[str, tuple[Any, str]] = {}
        for item in raw_keys:
            if not isinstance(item, dict):
                continue
            kid = item.get("kid")
            use = item.get("use")
            if not isinstance(kid, str) or not kid.strip():
                continue
            if use is not None and use != "sig":
                continue
            extracted = self._extract_key_and_kty(item)
            if extracted is not None:
                parsed_keys[kid.strip()] = extracted

        if not parsed_keys:
            raise AuthenticationUnavailableError("JWKS provider returned no usable signing keys.")
        return parsed_keys

    async def _get_asymmetric_key(self, *, kid: str, alg: str) -> Any:
        jwks_url = self._settings.resolved_auth_jwks_url
        if not jwks_url:
            raise AuthenticationUnavailableError(
                "Authentication JWKS URL is not configured."
            )

        now = time.monotonic()
        cached_entry = self._jwks_keys_by_kid.get(kid)
        if cached_entry is not None and now < self._jwks_expires_at:
            key, kty = cached_entry
            self._validate_alg_matches_kty(alg, kty)
            return key

        async with self._jwks_lock:
            now = time.monotonic()
            cached_entry = self._jwks_keys_by_kid.get(kid)
            if cached_entry is not None and now < self._jwks_expires_at:
                key, kty = cached_entry
                self._validate_alg_matches_kty(alg, kty)
                return key

            # Rate-limit JWKS refreshes caused by unknown kid values when cache is already populated
            cache_populated_and_fresh = bool(self._jwks_keys_by_kid) and now < self._jwks_expires_at
            cooldown = float(self._settings.auth_jwks_refresh_cooldown_seconds)
            if (
                cache_populated_and_fresh
                and self._last_unknown_kid_refresh_at > 0.0
                and (now - self._last_unknown_kid_refresh_at) < cooldown
            ):
                raise AuthenticationError("Unknown signing key identifier.")

            if cache_populated_and_fresh:
                self._last_unknown_kid_refresh_at = now
            fresh_keys = await self._fetch_jwks(jwks_url)
            self._jwks_keys_by_kid = fresh_keys
            self._jwks_expires_at = time.monotonic() + float(self._settings.auth_jwks_cache_ttl_seconds)

            refreshed = self._jwks_keys_by_kid.get(kid)
            if refreshed is None:
                raise AuthenticationError("Unknown signing key identifier.")
            key, kty = refreshed
            self._validate_alg_matches_kty(alg, kty)
            return key

    @staticmethod
    def _validate_alg_matches_kty(alg: str, kty: str) -> None:
        if alg == "ES256" and kty != "EC":
            raise AuthenticationError("JWT algorithm does not match JWK key type.")
        if alg == "RS256" and kty != "RSA":
            raise AuthenticationError("JWT algorithm does not match JWK key type.")

    async def verify_token(self, raw_token: str) -> AuthenticatedUser:
        """Verify JWT signature, expiry, issuer, audience, role, and UUID subject."""
        if not raw_token or len(raw_token.encode("utf-8")) > self._settings.auth_max_jwt_bytes:
            raise AuthenticationError("Access token is missing or exceeds allowed size.")

        if raw_token.count(".") != 2:
            raise AuthenticationError("Malformed access token.")

        try:
            header = jwt.get_unverified_header(raw_token)
        except InvalidTokenError as exc:
            raise AuthenticationError("Malformed access token header.") from exc

        if not isinstance(header, dict) or any(field in header for field in _FORBIDDEN_HEADER_FIELDS):
            raise AuthenticationError("Unsupported JWT header parameter.")

        alg = header.get("alg")
        if not isinstance(alg, str) or alg.lower() == "none":
            raise AuthenticationError("Unsigned or missing JWT algorithm is rejected.")

        expected_issuer = self._settings.resolved_auth_jwt_issuer
        if not expected_issuer:
            raise AuthenticationUnavailableError(
                "Authentication JWT issuer is not configured."
            )

        if alg in _ASYMMETRIC_ALGS:
            kid = header.get("kid")
            if not isinstance(kid, str) or not kid.strip():
                raise AuthenticationError("Asymmetric JWT must specify a valid key identifier.")
            verifying_key = await self._get_asymmetric_key(kid=kid.strip(), alg=alg)
            auth_method = "jwks"
        elif alg == "HS256":
            if not self._settings.supabase_jwt_secret:
                raise AuthenticationError("Symmetric HS256 JWT signing is not enabled.")
            verifying_key = self._settings.supabase_jwt_secret
            auth_method = "hs256"
        else:
            raise AuthenticationError("Unsupported JWT signing algorithm.")

        try:
            claims = jwt.decode(
                raw_token,
                key=verifying_key,
                algorithms=[alg],
                audience=self._settings.auth_jwt_audience,
                issuer=expected_issuer,
                leeway=self._settings.auth_clock_skew_seconds,
                options={
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": True,
                    "verify_aud": True,
                    "verify_iss": True,
                    "require": ["exp", "iat", "sub", "aud", "iss"],
                },
            )
        except InvalidTokenError as exc:
            raise AuthenticationError("Access token signature or claims validation failed.") from exc

        role = claims.get("role")
        if not isinstance(role, str) or role not in _ALLOWED_AUTHENTICATED_ROLES:
            raise AuthenticationError("Token role is not authorized for API access.")

        raw_sub = claims.get("sub")
        if not isinstance(raw_sub, str) or not raw_sub.strip():
            raise AuthenticationError("Token subject is missing.")

        try:
            user_uuid = UUID(raw_sub.strip())
        except ValueError as exc:
            raise AuthenticationError("Token subject must be a valid user UUID.") from exc

        return AuthenticatedUser(
            user_id=user_uuid,
            role=role,
            auth_method=auth_method,
        )


def extract_bearer_token(request: Request) -> str:
    """Extract Bearer token strictly from Authorization header without logging sensitive material."""
    auth_header = request.headers.get("Authorization")
    if not auth_header:
        raise AuthenticationError("Authorization Bearer header is required.")
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise AuthenticationError("Authorization header must use Bearer token scheme.")
    return parts[1].strip()


def get_jwt_verifier(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> SupabaseJWTVerifier:
    """Return app-scoped cached JWT verifier so JWKS cache & refresh cooldown persist cleanly."""
    verifier: SupabaseJWTVerifier | None = getattr(request.app.state, "jwt_verifier", None)
    if verifier is None:
        verifier = SupabaseJWTVerifier(settings)
        request.app.state.jwt_verifier = verifier
    return verifier


async def get_current_user(
    request: Request,
    verifier: SupabaseJWTVerifier = Depends(get_jwt_verifier),
) -> AuthenticatedUser:
    """FastAPI dependency returning verified AuthenticatedUser or failing closed with 401/503."""
    token = extract_bearer_token(request)
    return await verifier.verify_token(token)
