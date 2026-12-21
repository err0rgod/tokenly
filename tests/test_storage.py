"""Tests for the PEP 544 storage protocols and the in-memory reference store."""

import time

from tokenly_auth import InMemoryRateLimitStore, RateLimitStore, RevocationStore


class FakeStore:
    """Redis-like shim implementing just incr/expire."""

    def __init__(self):
        self.counters = {}

    def incr(self, key):
        self.counters[key] = self.counters.get(key, 0) + 1
        return self.counters[key]

    def expire(self, key, seconds):
        return True


class FakeRevocations:
    """Shim implementing just is_revoked."""

    def __init__(self):
        self.revoked = set()

    def is_revoked(self, jti):
        return jti in self.revoked


def test_shim_conforms_to_ratelimit_store_protocol():
    assert isinstance(FakeStore(), RateLimitStore)


def test_inmemory_store_conforms_to_ratelimit_store_protocol():
    assert isinstance(InMemoryRateLimitStore(), RateLimitStore)


def test_shim_conforms_to_revocation_store_protocol():
    assert isinstance(FakeRevocations(), RevocationStore)


def test_objects_missing_methods_fail_protocol_conformance():
    assert not isinstance(object(), RateLimitStore)
    assert not isinstance(object(), RevocationStore)


def test_revocation_store_shim_reports_revoked_jti():
    store = FakeRevocations()
    store.revoked.add("abc123")

    assert store.is_revoked("abc123") is True
    assert store.is_revoked("other") is False


def test_inmemory_incr_counts_requests():
    store = InMemoryRateLimitStore()

    assert store.incr("ratelimit:login:1.2.3.4") == 1
    assert store.incr("ratelimit:login:1.2.3.4") == 2
    assert store.incr("ratelimit:login:1.2.3.4") == 3


def test_inmemory_ttl_reports_remaining_window():
    store = InMemoryRateLimitStore()
    store.incr("k")
    store.expire("k", 60)

    ttl = store.ttl("k")
    assert ttl is not None
    assert 0 < ttl <= 60


def test_inmemory_ttl_none_for_unknown_or_unexpiring_keys():
    store = InMemoryRateLimitStore()
    assert store.ttl("missing") is None

    store.incr("no-expiry")
    assert store.ttl("no-expiry") is None


def test_inmemory_keys_expire_after_the_window(monkeypatch):
    store = InMemoryRateLimitStore()
    store.incr("k")
    store.incr("k")
    store.expire("k", 30)

    real_monotonic = time.monotonic
    monkeypatch.setattr(time, "monotonic", lambda: real_monotonic() + 31)

    assert store.ttl("k") is None
    assert store.incr("k") == 1  # expired window restarted the counter


def test_inmemory_expire_on_already_expiring_key_resets_the_window(monkeypatch):
    """Re-expiring a live key extends its window from now; the counter survives."""
    store = InMemoryRateLimitStore()
    store.incr("k")
    store.incr("k")
    store.expire("k", 30)

    real_monotonic = time.monotonic
    offset = [0]
    monkeypatch.setattr(time, "monotonic", lambda: real_monotonic() + offset[0])

    offset[0] = 20
    store.expire("k", 30)  # window now ends 50s after the first incr

    # 45s in: the original window would have lapsed, the extended one has not.
    offset[0] = 45
    ttl = store.ttl("k")
    assert ttl is not None
    assert 0 < ttl <= 5
    assert store.incr("k") == 3  # counter was not reset


def test_inmemory_store_marked_not_for_production():
    doc = InMemoryRateLimitStore.__doc__ or ""
    assert "not-for-production" in doc or "NOT for production" in doc
