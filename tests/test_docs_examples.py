"""Executable copies of the README snippets.

If a documented example ever stops working, this file fails. Keep it in sync with
README.md — it is the contract that the docs cannot silently lie.
"""

from datetime import datetime, timedelta, timezone

import pytest

from tokenly_auth import (
    AccountLockedError,
    ExpiredOtpError,
    ExpiredTokenError,
    InMemoryRateLimitStore,
    InvalidCredentialsError,
    InvalidTokenError,
    JWTHandler,
    OtpRecord,
    PasswordPolicy,
    RateLimitExceeded,
    RateLimiter,
    RefreshManager,
    RefreshTokenReuseError,
    RevokedTokenError,
    UsernamePolicy,
    extract_bearer_token,
    generate_otp,
    hash_otp,
    hash_password,
    record_failed_attempt,
    require_auth,
    reset_password,
    validate_creds_structure,
    validate_password,
    validate_username,
    verify_otp,
    verify_password,
)

SECRET = "a-long-random-secret-at-least-32-bytes"


def test_readme_password_hashing():
    hashed = hash_password("my_secure_password")
    assert hashed.startswith("$argon2")
    assert verify_password("my_secure_password", hashed) is True
    assert verify_password("wrong_password", hashed) is False

    new_hash = reset_password(hashed, "my_secure_password", "a_better_password")
    assert verify_password("a_better_password", new_hash) is True


def test_readme_access_tokens_with_claims_and_revocation():
    handler = JWTHandler(SECRET_KEY=SECRET)
    tokens = handler.create_jwt(
        sub="user_id_123",
        issuer="https://auth.example.com",
        audience="api://payments",
        scopes=["read:payments"],
    )
    assert set(tokens) == {"access_token", "refresh_token", "refresh_days"}

    payload = handler.verify_jwt(
        tokens["access_token"],
        audience="api://payments",
        issuer="https://auth.example.com",
        required_scopes=["read:payments"],
    )
    assert payload["sub"] == "user_id_123"
    assert "jti" in payload

    # Revocation is a callback over your own store.
    revoked_jtis = {payload["jti"]}
    with pytest.raises(RevokedTokenError):
        handler.verify_jwt(
            tokens["access_token"],
            audience="api://payments",
            is_revoked=lambda p: p["jti"] in revoked_jtis,
        )

    # The raw refresh token must be hashed before storage.
    manager = RefreshManager()
    stored = manager.hash_refresh_token(tokens["refresh_token"])
    assert len(stored) == 64
    assert stored == manager.hash_refresh_token(tokens["refresh_token"])


def test_readme_typed_exceptions():
    handler = JWTHandler(SECRET_KEY=SECRET)
    token = handler.create_jwt(sub="user_id_123", jwt_mins=-1)["access_token"]

    with pytest.raises(ExpiredTokenError):
        handler.verify_jwt(token)
    with pytest.raises(InvalidTokenError):
        handler.verify_jwt("not.a.jwt")


def test_readme_refresh_rotation():
    manager = RefreshManager()
    session = manager.new_session(sub="user_id_123", days=7)

    rotated = manager.rotate(session, session.raw_token)
    assert rotated.family_id == session.family_id
    assert rotated.jti != session.jti
    assert rotated.raw_token != session.raw_token

    # Presenting a stale token afterwards means theft.
    with pytest.raises(RefreshTokenReuseError):
        manager.rotate(rotated, session.raw_token)


def test_readme_rate_limiting(monkeypatch):
    now = 100.0
    monkeypatch.setattr("tokenly_auth.storage.time.monotonic", lambda: now)
    limiter = RateLimiter(storage_client=InMemoryRateLimitStore(), max_requests=5, window=60)

    for _ in range(5):
        assert limiter.check(identifier="203.0.113.7", action="login").allowed is True

    now += 55.5  # 4.5 seconds remain, rounded up to 5.
    result = limiter.check(identifier="203.0.113.7", action="login")
    assert result.allowed is False
    headers = result.headers()
    assert headers["X-RateLimit-Limit"] == "5"
    assert headers["X-RateLimit-Remaining"] == "0"
    assert headers["Retry-After"] == str(result.reset_after)

    # The raising style still works and carries retry_after.
    with pytest.raises(RateLimitExceeded) as exc_info:
        limiter.check_limit(identifier="203.0.113.7", action="login")
    assert exc_info.value.retry_after == result.reset_after == 5


def test_readme_bring_your_own_store():
    class MyRateLimitStore:
        """A RateLimitStore over your backend (Redis, Valkey, SQL, DynamoDB, ...)."""

        def __init__(self):
            self.counters = {}

        def incr(self, key: str) -> int:
            self.counters[key] = self.counters.get(key, 0) + 1
            return self.counters[key]

        def expire(self, key: str, seconds: int) -> None:
            # Schedule removal in your backend (Redis EXPIRE, a SQL job, ...).
            ...

        # Optional: ttl(key) -> int | None, used for accurate reset_after values.

    limiter = RateLimiter(storage_client=MyRateLimitStore(), max_requests=5, window=60)
    assert limiter.check(identifier="203.0.113.7", action="login").allowed is True
    # Without a ttl() method the result falls back to the configured window.
    assert limiter.check(identifier="203.0.113.7", action="login").reset_after == 60


def test_readme_protecting_a_route():
    handler = JWTHandler(SECRET_KEY=SECRET)
    revoked_jtis = set()

    @require_auth(jwt_handler=handler, is_revoked=lambda p: p["jti"] in revoked_jtis)
    def protected_route(payload):
        return f"Hello {payload['sub']}"

    access_token = handler.create_jwt(sub="user_id_123")["access_token"]
    token = extract_bearer_token(f"Bearer {access_token}")
    assert protected_route(token) == "Hello user_id_123"

    # extract_bearer_token rejects a missing header, wrong scheme, or empty token.
    with pytest.raises(InvalidTokenError):
        extract_bearer_token(None)
    with pytest.raises(InvalidTokenError):
        extract_bearer_token("Basic dXNlcjpwYXNz")


def test_readme_credential_validation():
    validate_password("Tr0ub4dor&3")  # default policy
    validate_username("nirbhay", UsernamePolicy(allowed_chars="alnum_-"))

    relaxed = PasswordPolicy(min_length=12, require_symbol=False)
    validate_password("CorrectHorse1BatteryStaple", relaxed)

    with pytest.raises(InvalidCredentialsError):
        validate_password("weak")

    @validate_creds_structure
    def signup(username: str, password: str):
        return username, password

    assert signup("nirbhay", "SecurePass1!") == ("nirbhay", "SecurePass1!")


def test_readme_otp_flow():
    code = generate_otp()
    assert len(code) == 6
    assert code.isdigit()

    record = hash_otp(code, ttl_seconds=300, max_attempts=5)
    assert record.max_attempts == 5
    assert record.attempts == 0

    assert verify_otp(code, record) is True

    # A wrong code raises InvalidCredentialsError (never "000000" by construction).
    wrong_code = "000000" if code != "000000" else "111111"
    with pytest.raises(InvalidCredentialsError):
        verify_otp(wrong_code, record)
    # The caller counts the failed attempt so verify_otp can enforce the lockout.
    record = record_failed_attempt(record)
    assert record.attempts == 1

    # Once attempts reach max_attempts, even the correct code is rejected.
    locked = record
    while locked.attempts < locked.max_attempts:
        locked = record_failed_attempt(locked)
    with pytest.raises(AccountLockedError):
        verify_otp(code, locked)

    # An expired record raises ExpiredOtpError before the digest is checked.
    stale = OtpRecord(
        code_hash=record.code_hash,
        expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
    )
    with pytest.raises(ExpiredOtpError):
        verify_otp(code, stale)
