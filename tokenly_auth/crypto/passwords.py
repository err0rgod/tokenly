"""
Security module for password hashing and verification.
Uses Argon2 for secure password hashing and provides brute-force protection
by tracking failed attempts and locking accounts temporarily.
"""

from typing import Optional, Tuple
from argon2 import PasswordHasher
import argon2.exceptions
from datetime import datetime, timezone
import logging

from tokenly_auth.exceptions import AccountLockedError, InvalidCredentialsError

# Initializing the password hashing and logging objects
ph = PasswordHasher()
logger = logging.getLogger(__name__)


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


def hash_password(password: str, user_id: Optional[str] = None) -> str:
    """
    Hashes the user's password using Argon2.

    Args:
        password (str): The plain-text password to hash.
        user_id (str, optional): Optional identifier for logging.

    Returns:
        str: The hashed password.
    """
    if user_id:
        logger.info(f"Hashed password of {user_id}")
    return ph.hash(password)


def verify_password(
    password: str,
    hash: str,
    user_id: Optional[str] = None,
    locked_until: Optional[datetime] = None,
    failed_attempts: Optional[int] = 0,
) -> bool:
    """
    Verifies a plain-text password against a stored hash.

    Args:
        password (str): The plain-text password to verify.
        hash (str): The stored Argon2 hash.
        user_id (str, optional): User identifier for logging.
        locked_until (datetime, optional): Current lock status.
        failed_attempts (int, optional): Current failed attempts count (not managed by this utility).

    Returns:
        bool: True if verification succeeds, False otherwise.

    Raises:
        AccountLockedError: If the account is currently locked.
        InvalidCredentialsError: If ``locked_until`` is a timezone-naive
            datetime (e.g. from ``datetime.utcnow()`` or a naive database
            timestamp); it cannot be compared against the aware UTC clock.
            Also raised when the stored hash is missing, not a ``str``, or
            undecodable: corrupt stored credentials are a data-integrity
            failure, distinct from a wrong password, which returns False.
    """
    now = datetime.now(timezone.utc)
    if locked_until is not None:
        _require_aware(locked_until, "locked_until")
    if locked_until and now < locked_until:
        logger.warning(f"account locked of user {user_id}")
        raise AccountLockedError("Account Locked Try again Later.")

    if not isinstance(hash, str):
        raise InvalidCredentialsError(
            "Stored password hash must be a str, got "
            f"{type(hash).__name__}: the stored credentials are corrupt or missing"
        )

    try:
        # Argon2 verify expects (hash, password)
        return ph.verify(hash, password)
    except argon2.exceptions.VerifyMismatchError:
        # Genuine wrong password: mismatch is a normal False, not an error.
        # VerifyMismatchError subclasses VerificationError, so it must be
        # caught first.
        logger.warning(f"Verification failed for {user_id}: password mismatch")
        return False
    except (argon2.exceptions.VerificationError, argon2.exceptions.InvalidHashError) as e:
        # Corrupt or undecodable stored hash: a data-integrity failure the
        # caller must hear about, not a wrong password.
        raise InvalidCredentialsError("Stored password hash is corrupt or undecodable") from e


def reset_password(
    old_hash: str, old_password_plain: str, new_password: str, user_id: Optional[str] = None
) -> str:
    """
    Utility to verify old password and generate a new hash.

    Args:
        old_hash (str): Current stored password hash.
        old_password_plain (str): Current plain-text password for verification.
        new_password (str): New plain-text password to hash.
        user_id (str, optional): User ID for logging.

    Returns:
        str: New password hash.

    Raises:
        InvalidCredentialsError: If the old password does not match the stored hash.
    """
    is_valid = verify_password(old_password_plain, old_hash, user_id=user_id)
    if not is_valid:
        raise InvalidCredentialsError("Invalid Password")

    return hash_password(new_password, user_id=user_id)


def needs_password_rehash(stored_hash: str) -> bool:
    """Checks whether a stored hash was produced with weaker-than-current Argon2 parameters.

    Uses the module-level ``ph`` instance so the threshold always matches the library's
    current defaults, without duplicating parameter comparisons in application code.

    Args:
        stored_hash (str): The Argon2 hash string retrieved from persistent storage.

    Returns:
        bool: ``True`` when the hash should be re-hashed on the next successful login,
            ``False`` when it already meets the current parameter requirements **or** when
            the string cannot be parsed as a valid Argon2 hash (the caller must treat an
            unparseable hash as invalid credentials — it cannot be upgraded).
    """
    try:
        return ph.check_needs_rehash(stored_hash)
    except (argon2.exceptions.InvalidHashError, ValueError):
        return False


def verify_and_rehash(
    password: str,
    stored_hash: str,
    user_id: Optional[str] = None,
) -> Tuple[bool, Optional[str]]:
    """Verifies a password and, when the stored hash is outdated, produces a fresh one.

    Delegates verification to :func:`verify_password` so that existing account-lock
    behaviour and audit logging are preserved.  A new hash is only produced when
    verification succeeds **and** :func:`needs_password_rehash` signals an upgrade is
    needed; callers should persist the new hash before the next login attempt.

    Args:
        password (str): The plain-text password supplied by the user.
        stored_hash (str): The Argon2 hash string retrieved from persistent storage.
        user_id (str, optional): User identifier forwarded to :func:`verify_password`
            for logging purposes.

    Returns:
        Tuple[bool, Optional[str]]:
            - ``(True, new_hash)`` — password is valid and the hash was upgraded.
            - ``(True, None)``     — password is valid and the hash is already current.
            - ``(False, None)``    — password does not match (or the account is locked,
              in which case :func:`verify_password` raises :class:`AccountLockedError`
              before this function returns).
    """
    is_valid = verify_password(password, stored_hash, user_id=user_id)
    if not is_valid:
        return (False, None)
    if needs_password_rehash(stored_hash):
        return (True, hash_password(password, user_id=user_id))
    return (True, None)
