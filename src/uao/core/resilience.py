"""Failure containment primitives: retry, circuit breaker, token bucket, bulkhead."""
from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass

from .types import ErrorCategory, UAOError


@dataclass(slots=True)
class RetryPolicy:
    max_attempts: int = 3
    base_delay: float = 0.05
    max_delay: float = 5.0
    multiplier: float = 2.0
    jitter: float = 0.5  # fraction of the delay randomised ("full jitter" blend)

    def delay(self, attempt: int) -> float:
        """Delay before attempt ``attempt+1`` (attempt is 1-based)."""
        d = min(self.max_delay, self.base_delay * (self.multiplier ** (attempt - 1)))
        if self.jitter:
            d = d * (1 - self.jitter) + random.random() * d * self.jitter
        return d

    def should_retry(self, err: UAOError, attempt: int, idempotent: bool) -> bool:
        if attempt >= self.max_attempts or not err.retryable:
            return False
        if err.category is ErrorCategory.UNKNOWN:
            return False  # never blindly retry an unclassified failure
        # A non-idempotent operation may only be retried when it provably did not run.
        if not idempotent and err.category not in (ErrorCategory.RATE_LIMITED,
                                                   ErrorCategory.TRANSIENT_UNAVAILABLE):
            return False
        return True


class CircuitBreaker:
    """Classic three-state breaker (CLOSED → OPEN → HALF_OPEN)."""

    __slots__ = ("threshold", "cooldown", "failures", "opened_at", "half_open_inflight")

    def __init__(self, threshold: int = 5, cooldown: float = 10.0):
        self.threshold = threshold
        self.cooldown = cooldown
        self.failures = 0
        self.opened_at = 0.0
        self.half_open_inflight = False

    @property
    def state(self) -> str:
        if self.failures < self.threshold:
            return "CLOSED"
        if time.monotonic() - self.opened_at >= self.cooldown:
            return "HALF_OPEN"
        return "OPEN"

    def allow(self) -> bool:
        st = self.state
        if st == "CLOSED":
            return True
        if st == "HALF_OPEN" and not self.half_open_inflight:
            self.half_open_inflight = True
            return True
        return False

    def on_success(self) -> None:
        self.failures = 0
        self.half_open_inflight = False

    def on_failure(self) -> None:
        self.failures += 1
        self.half_open_inflight = False
        if self.failures >= self.threshold:
            self.opened_at = time.monotonic()


class TokenBucket:
    """Rate limiter. ``rate`` tokens/second, burst ``capacity``."""

    __slots__ = ("rate", "capacity", "tokens", "updated")

    def __init__(self, rate: float, capacity: float | None = None):
        self.rate = rate
        self.capacity = capacity if capacity is not None else max(1.0, rate)
        self.tokens = self.capacity
        self.updated = time.monotonic()

    def _refill(self) -> None:
        t = time.monotonic()
        self.tokens = min(self.capacity, self.tokens + (t - self.updated) * self.rate)
        self.updated = t

    def try_acquire(self, n: float = 1.0) -> bool:
        self._refill()
        if self.tokens >= n:
            self.tokens -= n
            return True
        return False

    def wait_time(self, n: float = 1.0) -> float:
        self._refill()
        return 0.0 if self.tokens >= n else (n - self.tokens) / self.rate

    async def acquire(self, n: float = 1.0) -> None:
        while not self.try_acquire(n):
            await asyncio.sleep(self.wait_time(n))


class Bulkhead:
    """Bounded concurrency with an explicit queue limit (back-pressure)."""

    __slots__ = ("limit", "max_waiting", "_sem", "waiting", "inflight")

    def __init__(self, limit: int, max_waiting: int = 10_000):
        self.limit = limit
        self.max_waiting = max_waiting
        self._sem = asyncio.Semaphore(limit)
        self.waiting = 0
        self.inflight = 0

    async def __aenter__(self) -> "Bulkhead":
        if self._sem.locked() and self.waiting >= self.max_waiting:
            raise UAOError(ErrorCategory.RATE_LIMITED, "bulkhead queue full (back-pressure)",
                           code="backpressure")
        self.waiting += 1
        try:
            await self._sem.acquire()
        finally:
            self.waiting -= 1
        self.inflight += 1
        return self

    async def __aexit__(self, *exc: object) -> None:
        self.inflight -= 1
        self._sem.release()
