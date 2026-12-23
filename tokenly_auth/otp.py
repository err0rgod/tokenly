"""
One-time password (OTP) utilities for tokenly-auth.

This module is deliberately persistence- and transport-free: it generates
numeric codes, hashes them for safe storage, and verifies presented codes in
constant time. The caller owns delivery (email, SMS, authenticator app) and
persistence of the :class:`OtpRecord` fields - including incrementing
``attempts`` on each failed verification, which :func:`record_failed_attempt`
does in one call. When the record carries a ``max_attempts`` limit,
:func:`verify_otp` enforces it and raises :class:`AccountLockedError` once the
budget is spent. No I/O happens anywhere in this module, and raw codes are
never stored or logged.

The stored hash is unsalted SHA-256 over a 10^6 code space by design: at six
digits salting adds no meaningful brute-force resistance, so the real
mitigations are the short TTL and the ``max_attempts`` lockout. Both are
enforced here; persisting the record fields stays with the caller.

Warning:
    ``max_attempts=None`` (the default on :func:`hash_otp`) disables the
    lockout entirely, leaving the 10^6 code space brute-forceable within the
    TTL. Deployments SHOULD set a small limit (e.g. ``max_attempts=5``) and
    persist the record returned by :func:`record_failed_attempt` after every
    failed verification.
"""

import hashlib
import hmac
import secrets
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Optional

from tokenly_auth.exceptions import (
    AccountLockedError,
    ExpiredOtpError,
    InvalidCredentialsError,
)

_DIGITS = "0123456789"


def _require_aware(value: datetime, field: str) -> None:
    """Raises a typed error when a caller-supplied datetime is timezone-naive.

    Args:
        value (datetime): The datetime to validate.
        field (str): Name of the field, used in the error message.

    Raises:
        InvalidCredentialsError: If ``value`` lacks tzinfo; naive datetimes
            cannot be compared against the aware UTC clock used internally.
    """
    if value.tzinfo is None or value.utcoffset() is None:
        raise InvalidCredentialsError(
            f"{field} must be a timezone-aware UTC datetime, not a naive datetime"
        )


def generate_otp(length: int = 6) -> str:
    """Generate a numeric one-time password using a CSPRNG.

    Args:
        length (int): Number of digits in the code. Defaults to 6.

    Returns:
        str: A string of ``length`` random decimal digits. Leading zeros are
            possible and significant - always handle OTPs as strings, never as
            integers.
    """
    return "".join(secrets.choice(_DIGITS) for _ in range(length))


@dataclass(frozen=True)
class OtpRecord:
    """Storage-ready representation of a hashed OTP.

    Attributes:
        code_hash (str): SHA-256 hex digest of the code; the raw code is never
            stored.
        expires_at (datetime): Timezone-aware expiry instant. A code presented
            at or after this moment is rejected with :class:`ExpiredOtpError`.
        max_attempts (Optional[int]): Verification attempt limit enforced by
            :func:`verify_otp`. ``None`` (the default) disables lockout.
        attempts (int): Failed verification attempts so far, persisted by the
            caller. After each :class:`InvalidCredentialsError` the caller
            stores the new record returned by :func:`record_failed_attempt`;
            once ``attempts`` reaches a configured ``max_attempts``,
            :func:`verify_otp` raises :class:`AccountLockedError` even for the
            correct code.
    """

    code_hash: str
    expires_at: datetime
    max_attempts: Optional[int] = None
    attempts: int = 0


def hash_otp(code: str, ttl_seconds: int = 300, max_attempts: Optional[int] = None) -> OtpRecord:
    """Hash a plaintext OTP and build its storage record.

    Args:
        code (str): The plaintext code, as returned by :func:`generate_otp`. It
            is hashed immediately and never stored.
        ttl_seconds (int): Seconds until the code expires. Defaults to 300.
        max_attempts (int, optional): Attempt limit copied verbatim onto the
            record. See :class:`OtpRecord` for how :func:`verify_otp` enforces
            it against the caller-persisted ``attempts`` counter. The default
            ``None`` disables lockout entirely; prefer a small limit (e.g.
            ``max_attempts=5``), because the 10^6 code space is otherwise
            brute-forceable within the TTL. Use :func:`record_failed_attempt`
            to keep the counter in one call.

    Returns:
        OtpRecord: A record carrying the SHA-256 hex digest of ``code`` and a
            timezone-aware expiry instant.
    """
    digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
    return OtpRecord(code_hash=digest, expires_at=expires_at, max_attempts=max_attempts)


def record_failed_attempt(record: OtpRecord) -> OtpRecord:
    """Count a failed verification against an OTP record.

    :class:`OtpRecord` is frozen, so this helper returns a NEW record with
    ``attempts`` incremented by one; the original is never mutated. The caller
    must persist the returned record in place of the old one - call this once
    per :class:`InvalidCredentialsError` from :func:`verify_otp`, or the
    lockout budget is never spent.

    Args:
        record (OtpRecord): The stored record produced by :func:`hash_otp`,
            carrying the caller-persisted ``attempts`` counter.

    Returns:
        OtpRecord: A new record identical to ``record`` except with
            ``attempts`` incremented by one. Once ``attempts`` reaches a
            configured ``max_attempts``, :func:`verify_otp` raises
            :class:`AccountLockedError` even for the correct code.
    """
    return replace(record, attempts=record.attempts + 1)


def verify_otp(code: str, record: OtpRecord) -> bool:
    """Verify a presented OTP against a stored record.

    Checks run in a fixed fail-closed order: attempt lockout first, then
    expiry, then the digest. An expired code can therefore never be confused
    with a wrong one, and a locked-out record rejects even the correct code.
    Digests are compared with :func:`hmac.compare_digest`, making the
    comparison constant-time and resistant to timing attacks.

    Args:
        code (str): The plaintext code presented by the user.
        record (OtpRecord): The stored record produced by :func:`hash_otp`,
            carrying the caller-persisted ``attempts`` counter.

    Returns:
        bool: True when the code matches and has not expired.

    Raises:
        AccountLockedError: If ``record.max_attempts`` is set and
            ``record.attempts`` has already reached it.
        ExpiredOtpError: If the current time is at or past ``record.expires_at``.
        InvalidCredentialsError: If the code does not match the stored digest,
            or if ``record.expires_at`` is a timezone-naive datetime (e.g. from
            ``datetime.utcnow()`` or a naive database timestamp); it cannot be
            compared against the aware UTC clock.
    """
    if record.max_attempts is not None and record.attempts >= record.max_attempts:
        raise AccountLockedError("Maximum OTP attempts exceeded")

    _require_aware(record.expires_at, "OtpRecord.expires_at")
    if datetime.now(timezone.utc) >= record.expires_at:
        raise ExpiredOtpError("OTP has expired")

    digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(digest, record.code_hash):
        raise InvalidCredentialsError("Invalid OTP")

    return True
