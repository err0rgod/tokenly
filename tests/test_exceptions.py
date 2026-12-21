"""Tests for the typed exception hierarchy."""

import re
from datetime import datetime, timedelta, timezone

import pytest

from tokenly_auth import (
    AccountLockedError,
    ExpiredOtpError,
    ExpiredTokenError,
    InsufficientScopeError,
    InvalidCredentialsError,
    InvalidTokenError,
    RateLimitExceeded,
    RateLimiter,
    RefreshTokenReuseError,
    RevokedTokenError,
    TokenHandler,
    TokenlyError,
    hash_password,
    require_auth,
    reset_password,
    validate_creds_structure,
    verify_password,
)

SECRET = "unit-test-secret-key-long-enough-for-hs256"

ALL_EXCEPTIONS = [
    InvalidTokenError,
    ExpiredTokenError,
    RevokedTokenError,
    RateLimitExceeded,
    InvalidCredentialsError,
    AccountLockedError,
    RefreshTokenReuseError,
    ExpiredOtpError,
    InsufficientScopeError,
]


class FakeStore:
    """Redis-like shim implementing just incr/expire."""

    def __init__(self):
        self.counters = {}

    def incr(self, key):
        self.counters[key] = self.counters.get(key, 0) + 1
        return self.counters[key]

    def expire(self, key, seconds):
        return True


@pytest.mark.parametrize("exc", ALL_EXCEPTIONS)
def test_exceptions_inherit_tokenly_error_and_value_error(exc):
    assert issubclass(exc, TokenlyError)
    assert issubclass(exc, ValueError)


def test_expired_jwt_raises_expired_token_error():
    handler = TokenHandler(SECRET_KEY=SECRET)
    token = handler.create_jwt(sub="user-42", jwt_mins=-1)["access_token"]

    with pytest.raises(ExpiredTokenError, match="Token has Expired"):
        handler.verify_jwt(token)


def test_invalid_jwt_raises_invalid_token_error():
    handler = TokenHandler(SECRET_KEY=SECRET)

    with pytest.raises(InvalidTokenError, match="Invalid Token"):
        handler.verify_jwt("not.a.jwt")


def test_require_auth_missing_token_raises_invalid_token_error():
    @require_auth(jwt_handler=TokenHandler(SECRET_KEY=SECRET))
    def route(payload):  # pragma: no cover - never reached
        return payload

    with pytest.raises(InvalidTokenError, match="Authentication token is missing"):
        route("")


def test_require_auth_revoked_token_raises_revoked_token_error():
    handler = TokenHandler(SECRET_KEY=SECRET)
    token = handler.create_jwt(sub="user-42")["access_token"]

    @require_auth(jwt_handler=handler, is_revoked=lambda payload: True)
    def route(payload):  # pragma: no cover - never reached
        return payload

    with pytest.raises(RevokedTokenError, match="Token has been revoked"):
        route(token)


def test_rate_limit_exceeded_carries_retry_after():
    limiter = RateLimiter(FakeStore(), max_requests=2, window=30)
    limiter.check_limit("1.2.3.4")
    limiter.check_limit("1.2.3.4")

    with pytest.raises(RateLimitExceeded, match="Rate limit exceeded") as exc_info:
        limiter.check_limit("1.2.3.4")

    assert exc_info.value.retry_after == 30


def test_rate_limit_exceeded_retry_after_defaults_to_none():
    assert RateLimitExceeded("Rate limit exceeded").retry_after is None


def test_locked_account_raises_account_locked_error():
    locked_until = datetime.now(timezone.utc) + timedelta(minutes=5)

    with pytest.raises(AccountLockedError, match="Account Locked Try again Later."):
        verify_password("irrelevant", "irrelevant", locked_until=locked_until)


def test_reset_password_wrong_old_password_raises_invalid_credentials_error():
    old_hash = hash_password("OldPass1!")

    with pytest.raises(InvalidCredentialsError, match="Invalid Password"):
        reset_password(old_hash, "WrongPass1!", "NewPass1!")


@pytest.mark.parametrize(
    ("user_name", "password", "message"),
    [
        ("", "Pass1!abc", "Username and password are required"),
        ("validuser", "", "Username and password are required"),
        ("ab", "Pass1!abc", "Username must be between 3 and 15 characters"),
        ("user!!name", "Pass1!abc", "Username must be alphanumeric; no special characters allowed"),
        ("validuser", "Sh1!", "Password must be at least 8 characters long"),
        ("validuser", "pass1!abc", "Password must contain at least one uppercase letter"),
        ("validuser", "PASS1!ABC", "Password must contain at least one lowercase letter"),
        ("validuser", "Pass!abcd", "Password must contain at least one digit"),
        ("validuser", "Pass1abcd", "Password must contain at least one special character"),
    ],
)
def test_validator_violations_raise_invalid_credentials_error(user_name, password, message):
    @validate_creds_structure
    def register(u, p):  # pragma: no cover - never reached
        return u, p

    with pytest.raises(InvalidCredentialsError, match=re.escape(message)):
        register(user_name, password)


def test_exceptions_exported_from_package_root():
    import tokenly_auth

    for name in [exc.__name__ for exc in ALL_EXCEPTIONS] + ["TokenlyError"]:
        assert hasattr(tokenly_auth, name)
        assert name in tokenly_auth.__all__
