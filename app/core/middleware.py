"""Pure ASGI security middlewares for correlation IDs, streamed body limits, and pre-auth throttling."""

import json
import re
from typing import Any
from uuid import uuid4

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.logging import request_id_context
from app.core.rate_limit import SlidingWindowRateLimiter
from app.schemas.common import ErrorResponse

_VALID_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_EXEMPT_PRE_AUTH_PATHS: frozenset[str] = frozenset({"/", "/health", "/docs", "/redoc", "/openapi.json"})


def _json_error_response(
    *,
    status_code: int,
    error_code: str,
    message: str,
    request_id: str,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> tuple[bytes, list[tuple[bytes, bytes]]]:
    payload = ErrorResponse(error_code=error_code, message=message).model_dump()
    body = json.dumps(payload).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"x-request-id", request_id.encode("ascii")),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    return body, headers


async def _send_json_response(
    send: Send,
    *,
    status_code: int,
    body: bytes,
    headers: list[tuple[bytes, bytes]],
) -> None:
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


class CorrelationIdMiddleware:
    """Validate or generate X-Request-ID and attach it to logs and every HTTP response."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        raw_req_id: str | None = None
        for name, value in scope.get("headers", ()):
            if name.lower() == b"x-request-id":
                try:
                    raw_req_id = value.decode("ascii").strip()
                except UnicodeDecodeError:
                    raw_req_id = None
                break

        request_id = (
            raw_req_id
            if raw_req_id and _VALID_REQUEST_ID_RE.match(raw_req_id)
            else str(uuid4())
        )
        scope.setdefault("state", {})
        scope["state"]["request_id"] = request_id
        token = request_id_context.set(request_id)

        async def _send_with_request_id(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.lower() != b"x-request-id"
                ]
                headers.append((b"x-request-id", request_id.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, _send_with_request_id)
        finally:
            request_id_context.reset(token)


class MaxRequestBodySizeMiddleware:
    """Enforce bounded HTTP request body sizes including chunked and missing/misleading Content-Length."""

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self._max_bytes = max(1024, int(max_bytes))

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        if method in {"GET", "HEAD", "OPTIONS", "DELETE"}:
            await self.app(scope, receive, send)
            return

        request_id = str(scope.get("state", {}).get("request_id", "-"))
        content_length_raw: str | None = None
        for name, value in scope.get("headers", ()):
            if name.lower() == b"content-length":
                content_length_raw = value.decode("latin-1", errors="replace").strip()
                break

        if content_length_raw is not None:
            try:
                declared_length = int(content_length_raw)
            except ValueError:
                body, headers = _json_error_response(
                    status_code=400,
                    error_code="INVALID_CONTENT_LENGTH",
                    message="Invalid Content-Length header.",
                    request_id=request_id,
                )
                await _send_json_response(send, status_code=400, body=body, headers=headers)
                return

            if declared_length < 0:
                body, headers = _json_error_response(
                    status_code=400,
                    error_code="INVALID_CONTENT_LENGTH",
                    message="Invalid Content-Length header.",
                    request_id=request_id,
                )
                await _send_json_response(send, status_code=400, body=body, headers=headers)
                return

            if declared_length > self._max_bytes:
                body, headers = _json_error_response(
                    status_code=413,
                    error_code="REQUEST_BODY_TOO_LARGE",
                    message="Request payload exceeds the maximum allowed byte limit.",
                    request_id=request_id,
                )
                await _send_json_response(send, status_code=413, body=body, headers=headers)
                return

        # Always stream and count actual received body bytes (guards chunked / spoofed Content-Length)
        chunks: list[bytes] = []
        total_bytes = 0
        more_body = True
        while more_body:
            event = await receive()
            event_type = event.get("type")
            if event_type == "http.disconnect":
                return
            if event_type != "http.request":
                continue
            chunk = event.get("body", b"")
            if chunk:
                total_bytes += len(chunk)
                if total_bytes > self._max_bytes:
                    body, headers = _json_error_response(
                        status_code=413,
                        error_code="REQUEST_BODY_TOO_LARGE",
                        message="Request payload exceeds the maximum allowed byte limit.",
                        request_id=request_id,
                    )
                    await _send_json_response(send, status_code=413, body=body, headers=headers)
                    return
                chunks.append(chunk)
            more_body = bool(event.get("more_body", False))

        buffered = b"".join(chunks)
        sent = False

        async def _replay_receive() -> Message:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": buffered, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        await self.app(scope, _replay_receive, send)


class PreAuthRateLimitMiddleware:
    """Pre-authentication client-IP rate limiter protecting auth & JSON endpoints."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        limiter: SlidingWindowRateLimiter,
        limit_per_minute: int,
        trust_proxy_headers: bool = False,
    ) -> None:
        self.app = app
        self._limiter = limiter
        self._limit_per_minute = max(1, int(limit_per_minute))
        self._trust_proxy_headers = trust_proxy_headers

    def _client_key(self, scope: Scope) -> str:
        if self._trust_proxy_headers:
            for name, value in scope.get("headers", ()):
                if name.lower() == b"x-forwarded-for":
                    raw = value.decode("latin-1", errors="replace")
                    hops = [h.strip() for h in raw.split(",") if h.strip()]
                    if hops:
                        return f"preauth:{hops[-1][:64]}"
                    break
        client: Any = scope.get("client")
        host = str(client[0])[:64] if client and len(client) >= 1 and client[0] else "unknown"
        return f"preauth:{host}"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        if method == "OPTIONS" or path in _EXEMPT_PRE_AUTH_PATHS:
            await self.app(scope, receive, send)
            return

        allowed, retry_after = self._limiter.check_and_consume(
            self._client_key(scope),
            limit=self._limit_per_minute,
        )
        if not allowed:
            request_id = str(scope.get("state", {}).get("request_id", "-"))
            body, headers = _json_error_response(
                status_code=429,
                error_code="RATE_LIMIT_EXCEEDED",
                message="Too many requests. Please retry shortly.",
                request_id=request_id,
                extra_headers=[(b"retry-after", str(retry_after).encode("ascii"))],
            )
            await _send_json_response(send, status_code=429, body=body, headers=headers)
            return

        await self.app(scope, receive, send)
