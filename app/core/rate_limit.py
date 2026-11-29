"""Thread-safe bounded sliding-window rate limiter and safe client IP resolution."""

from collections import OrderedDict, deque
import math
import threading
import time

from fastapi import Request

from app.core.config import Settings


class SlidingWindowRateLimiter:
    """Bounded in-memory sliding-window limiter evicting expired and least-recently-used keys."""

    def __init__(
        self,
        *,
        window_seconds: float = 60.0,
        max_entries: int = 2048,
    ) -> None:
        self._window_seconds = float(window_seconds)
        self._max_entries = max(1, int(max_entries))
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    @property
    def entry_count(self) -> int:
        """Current number of tracked keys in bounded storage."""
        with self._lock:
            return len(self._buckets)

    def purge_expired(self, *, now: float | None = None) -> int:
        """Remove entries whose sliding-window timestamps have all expired."""
        current = time.monotonic() if now is None else now
        cutoff = current - self._window_seconds
        removed = 0
        with self._lock:
            stale_keys: list[str] = []
            for key, queue in self._buckets.items():
                while queue and queue[0] <= cutoff:
                    queue.popleft()
                if not queue:
                    stale_keys.append(key)
            for key in stale_keys:
                self._buckets.pop(key, None)
                removed += 1
        return removed

    def check_and_consume(
        self,
        key: str,
        *,
        limit: int,
        now: float | None = None,
    ) -> tuple[bool, int]:
        """Record a hit if below limit; returns (allowed, retry_after_seconds)."""
        current = time.monotonic() if now is None else now
        cutoff = current - self._window_seconds
        bounded_limit = max(1, int(limit))

        with self._lock:
            queue = self._buckets.get(key)
            if queue is None:
                # Sweep expired buckets before enforcing max_entries bound
                stale = [
                    k
                    for k, q in self._buckets.items()
                    if not q or q[-1] <= cutoff
                ]
                for k in stale:
                    self._buckets.pop(k, None)

                while len(self._buckets) >= self._max_entries:
                    self._buckets.popitem(last=False)

                queue = deque()
                self._buckets[key] = queue
            else:
                self._buckets.move_to_end(key)

            while queue and queue[0] <= cutoff:
                queue.popleft()

            if len(queue) >= bounded_limit:
                oldest = queue[0]
                retry_after = max(1, int(math.ceil((oldest + self._window_seconds) - current)))
                return False, retry_after

            queue.append(current)
            return True, 0


def resolve_client_ip(request: Request, settings: Settings) -> str:
    """Resolve client IP without trusting spoofable forwarding headers unless configured."""
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            # Rightmost non-empty hop appended by immediate trusted proxy boundary
            hops = [part.strip() for part in forwarded.split(",") if part.strip()]
            if hops:
                candidate = hops[-1][:64]
                return candidate
    if request.client and request.client.host:
        return request.client.host[:64]
    return "unknown"
