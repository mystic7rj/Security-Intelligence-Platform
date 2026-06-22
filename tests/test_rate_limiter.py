"""Tests for the token-bucket rate limiter."""

import time

import pytest

from ingestion.rate_limiter import RateLimiter


class TestRateLimiterInit:
    def test_rejects_zero_rate(self):
        with pytest.raises(ValueError, match="rate must be positive"):
            RateLimiter(rate=0, capacity=5)

    def test_rejects_negative_capacity(self):
        with pytest.raises(ValueError, match="capacity must be positive"):
            RateLimiter(rate=1.0, capacity=-1)


class TestAcquire:
    def test_immediate_acquires_up_to_capacity(self):
        limiter = RateLimiter(rate=1.0, capacity=3)
        for _ in range(3):
            assert limiter.acquire(timeout=0) is True
        # 4th should fail instantly (no tokens left, timeout=0)
        assert limiter.acquire(timeout=0) is False

    def test_tokens_refill_over_time(self):
        limiter = RateLimiter(rate=10.0, capacity=1)
        assert limiter.acquire(timeout=0) is True
        # Bucket empty — wait for refill
        assert limiter.acquire(timeout=0) is False
        time.sleep(0.15)
        assert limiter.acquire(timeout=0) is True

    def test_acquire_blocks_until_token_available(self):
        limiter = RateLimiter(rate=10.0, capacity=1)
        limiter.acquire()  # consume the single token
        start = time.monotonic()
        assert limiter.acquire(timeout=1.0) is True
        elapsed = time.monotonic() - start
        assert elapsed < 0.5  # should refill quickly at rate=10

    def test_timeout_returns_false(self):
        limiter = RateLimiter(rate=0.5, capacity=1)
        limiter.acquire()  # drain
        assert limiter.acquire(timeout=0.1) is False

    def test_capacity_caps_tokens(self):
        limiter = RateLimiter(rate=100.0, capacity=2)
        time.sleep(0.1)  # would add 10 tokens, but capped at 2
        assert limiter.acquire(timeout=0) is True
        assert limiter.acquire(timeout=0) is True
        assert limiter.acquire(timeout=0) is False
