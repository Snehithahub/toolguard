"""In-process token-bucket rate limiter keyed by (client, bucket)."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from threading import Lock


@dataclass
class _Bucket:
    tokens: float
    updated: float


class RateLimiter:
    """Token bucket per key. ``capacity`` requests are allowed per ``per_seconds`` window,
    refilled continuously. Single-process only; see README for the multi-replica roadmap."""

    def __init__(self, clock: Callable[[], float] = time.monotonic,
                 max_keys: int = 100_000) -> None:
        self._clock = clock
        self._buckets: dict[tuple[str, str], _Bucket] = {}
        self._lock = Lock()
        self._max_keys = max_keys

    def check(self, client: str, bucket: str, capacity: int, per_seconds: float) -> float:
        """Consume one token. Returns 0.0 if allowed, else seconds until a token is available."""
        rate = capacity / per_seconds
        now = self._clock()
        with self._lock:
            key = (client, bucket)
            b = self._buckets.get(key)
            if b is None:
                if len(self._buckets) >= self._max_keys:
                    self._buckets.clear()
                b = self._buckets[key] = _Bucket(tokens=float(capacity), updated=now)
            b.tokens = min(float(capacity), b.tokens + (now - b.updated) * rate)
            b.updated = now
            if b.tokens >= 1.0:
                b.tokens -= 1.0
                return 0.0
            return (1.0 - b.tokens) / rate
