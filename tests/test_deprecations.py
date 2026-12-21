"""Tests for the 2.0.0 deprecation aliases (issue #8).

Every pre-2.0 name must keep working, emit exactly one DeprecationWarning per
call, and point the warning at the caller's code (stacklevel=2) rather than at
the alias inside tokenly_auth. The canonical names must not warn at all.
"""

import warnings

import pytest

from tokenly_auth import (
    JWTHandler,
    RateLimiter,
    RevokedTokenError,
    Security,
    hash_password,
    jwtHandler,
    require_auth,
    resetPassword,
    reset_password,
    verifyPassword,
    verify_password,
)

SECRET = "unit-test-secret-key-long-enough-for-hs256"


class FakeStore:
    """Minimal RateLimitStore shim for the RateLimiter tests."""

    def __init__(self):
        self.counters = {}

    def incr(self, key):
        self.counters[key] = self.counters.get(key, 0) + 1
        return self.counters[key]

    def expire(self, key, seconds):
        return True


@pytest.fixture()
def handler():
    return JWTHandler(SECRET_KEY=SECRET)


@pytest.fixture()
def stored_hash():
    return hash_password("OldPass1!")


def _deprecation_warnings(caught):
    """Filters a recorded warning list down to DeprecationWarnings."""
    return [w for w in caught if issubclass(w.category, DeprecationWarning)]


def _assert_single_warning_pointing_here(caught, canonical_name):
    """Asserts exactly one DeprecationWarning, raised at this test file."""
    hits = _deprecation_warnings(caught)
    assert len(hits) == 1
    assert canonical_name in str(hits[0].message)
    # stacklevel=2 must attribute the warning to user code (this file).
    assert hits[0].filename == __file__


# ---------------------------------------------------------------------------
# Password aliases
# ---------------------------------------------------------------------------


def test_verifyPassword_warns_once_and_delegates(stored_hash):
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert verifyPassword("OldPass1!", stored_hash) is True
    _assert_single_warning_pointing_here(caught, "verify_password")


def test_resetPassword_warns_once_and_delegates(stored_hash):
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        new_hash = resetPassword(stored_hash, "OldPass1!", "NewPass1!")
    _assert_single_warning_pointing_here(caught, "reset_password")
    assert verify_password("NewPass1!", new_hash) is True


# ---------------------------------------------------------------------------
# JWT aliases
# ---------------------------------------------------------------------------


def test_createJwt_warns_once_and_delegates(handler):
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        tokens = handler.createJwt(sub="user-1")
    _assert_single_warning_pointing_here(caught, "create_jwt")
    assert set(tokens) == {"access_token", "refresh_token", "refresh_days"}


def test_verifyJwt_warns_once_and_delegates(handler):
    token = handler.create_jwt(sub="user-1")["access_token"]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        payload = handler.verifyJwt(token)
    _assert_single_warning_pointing_here(caught, "verify_jwt")
    assert payload["sub"] == "user-1"


def test_jwtHandler_constructor_warns_once():
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        legacy = jwtHandler(SECRET_KEY=SECRET)
    _assert_single_warning_pointing_here(caught, "JWTHandler")
    # Subclassing keeps isinstance checks working across both names.
    assert isinstance(legacy, JWTHandler)


# ---------------------------------------------------------------------------
# require_auth isBlacklisted flag
# ---------------------------------------------------------------------------


def test_require_auth_isBlacklisted_warns_once_and_still_rejects(handler):
    token = handler.create_jwt(sub="user-1")["access_token"]

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")

        @require_auth(jwt_handler=handler, isBlacklisted=True)
        def route(payload):  # pragma: no cover - never reached
            return payload

    _assert_single_warning_pointing_here(caught, "is_revoked")

    # Behaviour preserved: the legacy flag still rejects the token, and the
    # warning fires once at decoration time instead of on every request.
    with warnings.catch_warnings(record=True) as call_caught:
        warnings.simplefilter("always")
        with pytest.raises(RevokedTokenError, match="Token has been revoked"):
            route(token)
    assert _deprecation_warnings(call_caught) == []


# ---------------------------------------------------------------------------
# RateLimiter.maxRequests property
# ---------------------------------------------------------------------------


def test_maxRequests_property_warns_once():
    limiter = RateLimiter(FakeStore(), max_requests=3)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert limiter.maxRequests == 3
    _assert_single_warning_pointing_here(caught, "max_requests")


def test_maxRequests_setter_warns_once_and_delegates():
    """The 1.x attribute was writable; assignment warns and updates max_requests."""
    limiter = RateLimiter(FakeStore(), max_requests=3)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        limiter.maxRequests = 5
    _assert_single_warning_pointing_here(caught, "max_requests")
    assert limiter.max_requests == 5


# ---------------------------------------------------------------------------
# Security dict legacy keys
# ---------------------------------------------------------------------------


def test_security_verify_key_warns_once(stored_hash):
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert Security["verify"]("OldPass1!", stored_hash) is True
    _assert_single_warning_pointing_here(caught, "verify_password")


def test_security_reset_key_warns_once(stored_hash):
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        new_hash = Security["reset"](stored_hash, "OldPass1!", "NewPass1!")
    _assert_single_warning_pointing_here(caught, "reset_password")
    assert verify_password("NewPass1!", new_hash) is True


def test_pytest_warns_style_check_for_every_alias(stored_hash, handler):
    """The same assertions in the pytest.warns style, one block per alias."""
    with pytest.warns(DeprecationWarning):
        verifyPassword("OldPass1!", stored_hash)
    with pytest.warns(DeprecationWarning):
        resetPassword(stored_hash, "OldPass1!", "NewPass1!")
    with pytest.warns(DeprecationWarning):
        handler.createJwt(sub="user-1")
    with pytest.warns(DeprecationWarning):
        handler.verifyJwt(handler.create_jwt(sub="user-1")["access_token"])
    with pytest.warns(DeprecationWarning):
        jwtHandler(SECRET_KEY=SECRET)
    with pytest.warns(DeprecationWarning):
        require_auth(jwt_handler=handler, isBlacklisted=True)
    with pytest.warns(DeprecationWarning):
        RateLimiter(FakeStore(), max_requests=3).maxRequests
    with pytest.warns(DeprecationWarning):
        Security["verify"]("OldPass1!", stored_hash)
    with pytest.warns(DeprecationWarning):
        Security["reset"](stored_hash, "OldPass1!", "NewPass1!")


# ---------------------------------------------------------------------------
# Canonical names stay silent
# ---------------------------------------------------------------------------


def test_canonical_calls_emit_no_deprecation_warning(stored_hash):
    handler = JWTHandler(SECRET_KEY=SECRET)
    limiter = RateLimiter(FakeStore(), max_requests=3)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")

        assert verify_password("OldPass1!", stored_hash) is True
        new_hash = reset_password(stored_hash, "OldPass1!", "NewPass1!")
        assert Security["verify_password"]("NewPass1!", new_hash) is True
        assert Security["reset_password"](new_hash, "NewPass1!", "NewPass2!")
        assert Security["hash_password"]("Another1!").startswith("$argon2")

        tokens = handler.create_jwt(sub="user-1")
        payload = handler.verify_jwt(tokens["access_token"])
        assert payload["sub"] == "user-1"

        assert limiter.max_requests == 3

        @require_auth(jwt_handler=handler, is_revoked=lambda p: False)
        def route(payload):
            return payload["sub"]

        assert route(tokens["access_token"]) == "user-1"

    assert _deprecation_warnings(caught) == []
