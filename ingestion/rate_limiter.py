"""
Token-bucket rate limiter — reusable across all API clients.

Usage:
    limiter = RateLimiter(rate=5.0, capacity=10)
    limiter.acquire()  # blocks until a token is available
"""

import threading
import time


class RateLimiter:
    """Thread-safe token-bucket rate limiter.

    Args:
        rate: Tokens added per second.
        capacity: Maximum tokens the bucket can hold.
    """

    def __init__(self, rate: float, capacity: int) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        if capacity <= 0:
            raise ValueError("capacity must be positive")

        self._rate = rate
        self._capacity = capacity
        self._tokens = float(capacity)
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()

    def _refill(self) -> None:
        """Add tokens accrued since the last refill (must hold lock)."""
        now = time.monotonic()
        elapsed = now - self._last_refill
        self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
        self._last_refill = now

    def acquire(self, timeout: float | None = None) -> bool:
        """Block until a token is available, then consume it.

        Args:
            timeout: Max seconds to wait. ``None`` means wait forever.

        Returns:
            True if a token was acquired, False if the timeout expired.
        """
        deadline = None if timeout is None else time.monotonic() + timeout

        while True:
            with self._lock:
                self._refill()
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return True
                wait = (1.0 - self._tokens) / self._rate

            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                wait = min(wait, remaining)

            time.sleep(wait)
