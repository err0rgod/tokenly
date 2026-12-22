"""Tests for the storage-agnostic rate limiter."""

import pytest

from tokenly_auth import RateLimitExceeded, RateLimiter, RateLimitResult


class FakeStore:
    """Redis-like shim implementing just incr/expire."""

    def __init__(self):
        self.counters = {}
        self.expirations = {}
        self.calls = []

    def incr(self, key):
        self.calls.append(("incr", key))
        self.counters[key] = self.counters.get(key, 0) + 1
        return self.counters[key]

    def expire(self, key, seconds):
        self.calls.append(("expire", key, seconds))
        self.expirations[key] = seconds
        return True


def test_allows_requests_under_the_limit():
    store = FakeStore()
    limiter = RateLimiter(store, max_requests=3, window=30)

    assert limiter.check_limit("1.2.3.4") == 1
    assert limiter.check_limit("1.2.3.4") == 2
    assert limiter.check_limit("1.2.3.4") == 3


def test_blocks_past_the_limit():
    limiter = RateLimiter(FakeStore(), max_requests=2, window=30)
    limiter.check_limit("1.2.3.4")
    limiter.check_limit("1.2.3.4")

    with pytest.raises(ValueError, match="Rate limit exceeded"):
        limiter.check_limit("1.2.3.4")


def test_sets_ttl_only_on_first_request():
    store = FakeStore()
    limiter = RateLimiter(store, max_requests=10, window=45)
    limiter.check_limit("1.2.3.4")
    limiter.check_limit("1.2.3.4")

    expiries = [c for c in store.calls if c[0] == "expire"]
    assert len(expiries) == 1
    assert expiries[0] == ("expire", "ratelimit:login:1.2.3.4", 45)


def test_identifiers_and_actions_are_isolated():
    store = FakeStore()
    limiter = RateLimiter(store, max_requests=1, window=60)

    limiter.check_limit("alice", action="login")
    limiter.check_limit("bob", action="login")
    limiter.check_limit("alice", action="signup")

    assert set(store.counters) == {
        "ratelimit:login:alice",
        "ratelimit:login:bob",
        "ratelimit:signup:alice",
    }


class FakeStoreWithTtl(FakeStore):
    """FakeStore that also exposes ttl()."""

    def __init__(self, ttl_value):
        super().__init__()
        self.ttl_value = ttl_value

    def ttl(self, key):
        return self.ttl_value


def test_check_returns_ratelimit_result_fields():
    store = FakeStore()
    limiter = RateLimiter(store, max_requests=3, window=30)

    result = limiter.check("1.2.3.4")

    assert isinstance(result, RateLimitResult)
    assert result.allowed is True
    assert result.limit == 3
    assert result.used == 1
    assert result.remaining == 2
    assert result.reset_after == 30
    assert result.key == "ratelimit:login:1.2.3.4"


def test_check_does_not_raise_when_limit_exceeded():
    limiter = RateLimiter(FakeStore(), max_requests=1, window=60)

    first = limiter.check("1.2.3.4")
    assert first.allowed is True

    second = limiter.check("1.2.3.4")  # must not raise
    assert second.allowed is False
    assert second.used == 2
    assert second.remaining == 0


def test_headers_shape_when_allowed():
    limiter = RateLimiter(FakeStore(), max_requests=2, window=45)
    result = limiter.check("1.2.3.4")

    headers = result.headers()
    assert headers["X-RateLimit-Limit"] == "2"
    assert headers["X-RateLimit-Remaining"] == "1"
    assert headers["X-RateLimit-Reset"] == "45"
    assert "Retry-After" not in headers


def test_headers_include_retry_after_only_when_blocked():
    limiter = RateLimiter(FakeStore(), max_requests=1, window=45)
    limiter.check("1.2.3.4")
    result = limiter.check("1.2.3.4")

    headers = result.headers()
    assert headers["X-RateLimit-Limit"] == "1"
    assert headers["X-RateLimit-Remaining"] == "0"
    assert headers["X-RateLimit-Reset"] == "45"
    assert headers["Retry-After"] == "45"


def test_check_uses_store_ttl_when_available():
    store = FakeStoreWithTtl(ttl_value=12)
    limiter = RateLimiter(store, max_requests=5, window=60)

    assert limiter.check("1.2.3.4").reset_after == 12


def test_check_falls_back_to_window_without_ttl():
    limiter = RateLimiter(FakeStore(), max_requests=5, window=33)

    assert limiter.check("1.2.3.4").reset_after == 33


def test_check_falls_back_to_window_when_ttl_unusable():
    store = FakeStoreWithTtl(ttl_value=None)
    limiter = RateLimiter(store, max_requests=5, window=33)

    assert limiter.check("1.2.3.4").reset_after == 33


def test_check_limit_backwards_compatible_returns_int_and_raises():
    store = FakeStore()
    limiter = RateLimiter(store, max_requests=1, window=25)

    assert limiter.check_limit("1.2.3.4") == 1

    with pytest.raises(RateLimitExceeded) as exc_info:
        limiter.check_limit("1.2.3.4")
    assert exc_info.value.retry_after == 25
    assert str(exc_info.value) == "Rate limit exceeded. Try again in 25 seconds"


@pytest.mark.parametrize("ttl, expected", [(35, 35), (5, 5), (1, 1), (None, 60), (0, 60), (-1, 60)])
def test_check_limit_reports_remaining_ttl_or_window(ttl, expected):
    store = FakeStoreWithTtl(ttl_value=60)
    limiter = RateLimiter(store, max_requests=1, window=60)
    assert limiter.check_limit("alice") == 1

    store.ttl_value = ttl
    with pytest.raises(RateLimitExceeded) as exc_info:
        limiter.check_limit("alice")

    assert exc_info.value.retry_after == expected
    assert str(exc_info.value) == f"Rate limit exceeded. Try again in {expected} seconds"
