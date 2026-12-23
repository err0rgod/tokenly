"""Tests for the OTP utility layer (generate/hash/verify)."""

import hashlib
import hmac
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from tokenly_auth import (
    AccountLockedError,
    ExpiredOtpError,
    InvalidCredentialsError,
    OtpRecord,
    generate_otp,
    hash_otp,
    record_failed_attempt,
    verify_otp,
)


def test_generate_otp_default_length_and_charset():
    for _ in range(50):
        code = generate_otp()
        assert isinstance(code, str)
        assert len(code) == 6
        assert code.isdigit()


@pytest.mark.parametrize("length", [4, 8, 10])
def test_generate_otp_configurable_length(length):
    assert len(generate_otp(length)) == length


def test_hash_otp_returns_sha256_hex_never_raw():
    record = hash_otp("123456")
    assert isinstance(record, OtpRecord)
    assert len(record.code_hash) == 64
    assert all(char in "0123456789abcdef" for char in record.code_hash)
    assert record.code_hash == hashlib.sha256(b"123456").hexdigest()
    assert record.code_hash != "123456"


def test_hash_otp_expires_at_is_tz_aware_and_respects_ttl():
    before = datetime.now(timezone.utc)
    record = hash_otp("123456", ttl_seconds=60)
    assert record.expires_at.tzinfo is not None
    assert record.expires_at.utcoffset() is not None
    assert before + timedelta(seconds=59) < record.expires_at < before + timedelta(seconds=61)


def test_hash_otp_default_ttl_is_300_seconds():
    before = datetime.now(timezone.utc)
    record = hash_otp("123456")
    assert before + timedelta(seconds=299) < record.expires_at < before + timedelta(seconds=301)


def test_verify_otp_round_trip_returns_true():
    code = generate_otp()
    record = hash_otp(code)
    assert verify_otp(code, record) is True


def test_verify_otp_round_trip_with_leading_zeros():
    record = hash_otp("012345")
    assert verify_otp("012345", record) is True


def test_verify_otp_wrong_code_raises_invalid_credentials_error():
    record = hash_otp("123456")
    with pytest.raises(InvalidCredentialsError, match="Invalid OTP"):
        verify_otp("654321", record)


def _expired_record(code: str) -> OtpRecord:
    return OtpRecord(
        code_hash=hashlib.sha256(code.encode("utf-8")).hexdigest(),
        expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
    )


def test_verify_otp_expired_raises_expired_otp_error():
    record = _expired_record("123456")
    with pytest.raises(ExpiredOtpError, match="expired"):
        verify_otp("123456", record)


def test_expired_error_is_distinct_from_wrong_code_error():
    record = _expired_record("123456")
    with pytest.raises(ExpiredOtpError) as exc_info:
        verify_otp("123456", record)
    assert not isinstance(exc_info.value, InvalidCredentialsError)


def test_expired_record_rejects_even_the_correct_code_before_comparing():
    # Expiry is checked before the digest, so an expired code reports
    # ExpiredOtpError regardless of whether the presented code matches.
    record = _expired_record("123456")
    with pytest.raises(ExpiredOtpError):
        verify_otp("123456", record)
    with pytest.raises(ExpiredOtpError):
        verify_otp("000000", record)


def test_otp_record_attempt_budget_fields():
    assert hash_otp("123456").max_attempts is None
    assert hash_otp("123456").attempts == 0
    record = hash_otp("123456", max_attempts=3)
    assert record.max_attempts == 3
    assert record.attempts == 0


def test_verify_otp_raises_account_locked_once_attempts_exhausted():
    """A record at its max_attempts limit rejects even the correct code."""
    record = replace(hash_otp("123456", max_attempts=3), attempts=3)

    with pytest.raises(AccountLockedError, match="Maximum OTP attempts exceeded"):
        verify_otp("123456", record)


def test_verify_otp_below_attempt_limit_still_verifies():
    record = replace(hash_otp("123456", max_attempts=3), attempts=2)
    assert verify_otp("123456", record) is True


def test_verify_otp_without_max_attempts_never_locks():
    record = replace(hash_otp("123456"), attempts=99)
    assert verify_otp("123456", record) is True


def test_record_failed_attempt_increments_attempts():
    record = hash_otp("123456", max_attempts=5)
    assert record_failed_attempt(record).attempts == 1
    assert record_failed_attempt(record_failed_attempt(record)).attempts == 2


def test_record_failed_attempt_preserves_other_fields():
    record = hash_otp("123456", ttl_seconds=60, max_attempts=5)
    updated = record_failed_attempt(record)
    assert updated.code_hash == record.code_hash
    assert updated.expires_at == record.expires_at
    assert updated.max_attempts == record.max_attempts


def test_record_failed_attempt_returns_new_record_leaving_original_unchanged():
    record = hash_otp("123456", max_attempts=5)
    updated = record_failed_attempt(record)
    assert isinstance(updated, OtpRecord)
    assert updated is not record
    assert record.attempts == 0  # frozen: the original is never mutated


def test_record_failed_attempt_reaching_max_attempts_locks_even_correct_code():
    record = hash_otp("123456", max_attempts=3)
    for _ in range(3):
        record = record_failed_attempt(record)
    assert record.attempts == 3
    with pytest.raises(AccountLockedError, match="Maximum OTP attempts exceeded"):
        verify_otp("123456", record)


def test_record_failed_attempt_with_default_max_attempts_never_locks():
    """Backwards-compat pin (#27): the default max_attempts=None means no lockout."""
    record = hash_otp("123456")  # max_attempts default is None, unchanged
    assert record.max_attempts is None
    for _ in range(20):
        record = record_failed_attempt(record)
    assert record.attempts == 20
    assert verify_otp("123456", record) is True


def test_verify_otp_with_naive_expires_at_raises_typed_error():
    """A naive record.expires_at must raise a TokenlyError, never a raw TypeError (#21)."""
    record = OtpRecord(
        code_hash=hashlib.sha256(b"123456").hexdigest(),
        expires_at=datetime.now() + timedelta(seconds=60),  # intentionally tz-naive
    )

    with pytest.raises(InvalidCredentialsError, match="expires_at") as exc_info:
        verify_otp("123456", record)
    assert not isinstance(exc_info.value, TypeError)


def test_lockout_is_checked_before_expiry_and_digest():
    """Fail-closed order: lockout wins over both expiry and a correct code."""
    record = OtpRecord(
        code_hash=hashlib.sha256(b"123456").hexdigest(),
        expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
        max_attempts=1,
        attempts=1,
    )
    with pytest.raises(AccountLockedError):
        verify_otp("123456", record)


def test_verify_otp_uses_constant_time_compare(monkeypatch):
    calls = []
    real_compare_digest = hmac.compare_digest

    def spy(a, b):
        calls.append((a, b))
        return real_compare_digest(a, b)

    monkeypatch.setattr(hmac, "compare_digest", spy)

    record = hash_otp("123456")
    assert verify_otp("123456", record) is True
    assert calls == [(hashlib.sha256(b"123456").hexdigest(), record.code_hash)]
