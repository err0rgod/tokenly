"""
One-time password (OTP) utilities for tokenly-auth.

This module is deliberately persistence- and transport-free: it generates
numeric codes, hashes them for safe storage, and verifies presented codes in
constant time. The caller owns delivery (email, SMS, authenticator app),
persistence of the :class:`OtpRecord` fields, and counting of verification
attempts. No I/O happens anywhere in this module, and raw codes are never
stored or logged.
"""

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from tokenly_auth.exceptions import ExpiredOtpError, InvalidCredentialsError

_DIGITS = "0123456789"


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
        max_attempts (Optional[int]): Attempt-limit METADATA only. This module
            never counts or persists verification attempts; the caller stores
            this value alongside the record, increments its own attempt counter
            on each failed :func:`verify_otp` call, and refuses further
            verification once the counter reaches ``max_attempts``.
    """

    code_hash: str
    expires_at: datetime
    max_attempts: Optional[int] = None


def hash_otp(code: str, ttl_seconds: int = 300, max_attempts: Optional[int] = None) -> OtpRecord:
    """Hash a plaintext OTP and build its storage record.

    Args:
        code (str): The plaintext code, as returned by :func:`generate_otp`. It
            is hashed immediately and never stored.
        ttl_seconds (int): Seconds until the code expires. Defaults to 300.
        max_attempts (int, optional): Attempt-limit metadata copied verbatim
            onto the record. See :class:`OtpRecord` for who enforces it.

    Returns:
        OtpRecord: A record carrying the SHA-256 hex digest of ``code`` and a
            timezone-aware expiry instant.
    """
    digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
    return OtpRecord(code_hash=digest, expires_at=expires_at, max_attempts=max_attempts)


def verify_otp(code: str, record: OtpRecord) -> bool:
    """Verify a presented OTP against a stored record.

    Expiry is checked before the digest so an expired code can never be
    confused with a wrong one. Digests are compared with
    :func:`hmac.compare_digest`, making the comparison constant-time and
    resistant to timing attacks.

    Args:
        code (str): The plaintext code presented by the user.
        record (OtpRecord): The stored record produced by :func:`hash_otp`.

    Returns:
        bool: True when the code matches and has not expired.

    Raises:
        ExpiredOtpError: If the current time is at or past ``record.expires_at``.
        InvalidCredentialsError: If the code does not match the stored digest.
    """
    if datetime.now(timezone.utc) >= record.expires_at:
        raise ExpiredOtpError("OTP has expired")

    digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(digest, record.code_hash):
        raise InvalidCredentialsError("Invalid OTP")

    return True
