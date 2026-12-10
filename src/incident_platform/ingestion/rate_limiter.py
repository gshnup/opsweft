"""In-process sliding-window rate limiter per client IP."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    """Thread-safe sliding window rate limiter with idle bucket pruning."""

    def __init__(self, max_requests: int = 60, window_seconds: float = 60.0) -> None:
        self.max_requests = max(1, max_requests)
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def _evict_stale_locked(self, cutoff: float) -> None:
        stale_keys = []
        for key, dq in self._buckets.items():
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                stale_keys.append(key)
        for key in stale_keys:
            del self._buckets[key]

    def is_limited(self, client_key: str) -> bool:
        """Check whether client_key has already reached max_requests without recording."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._buckets.get(client_key)
            if q is None:
                return False
            while q and q[0] <= cutoff:
                q.popleft()
            if not q:
                del self._buckets[client_key]
                return False
            return len(q) >= self.max_requests

    def allow(self, client_key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._buckets[client_key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                return False
            q.append(now)
            if len(self._buckets) > 1000:
                self._evict_stale_locked(cutoff)
            return True
