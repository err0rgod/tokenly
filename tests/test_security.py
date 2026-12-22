from datetime import datetime, timedelta

import pytest

from tokenly_auth import (
    InvalidCredentialsError,
    hash_password,
    reset_password,
    verify_password,
)


def test_password_hashing():
    """Test that passwords are hashed correctly."""
    plain = "SecurePassword123!"
    # hash_password takes (password, user_id=None)
    hashed = hash_password(plain)

    assert hashed != plain
    assert hashed.startswith("$argon2")


def test_password_verification_success():
    """Test successful password verification."""
    plain = "SecurePassword123!"
    hashed = hash_password(plain)

    # verify_password(password, hash, user_id, locked_until, failed_attempts)
    assert verify_password(plain, hashed) is True


def test_password_verification_failure():
    """Test failed password verification."""
    plain = "SecurePassword123!"
    hashed = hash_password(plain)

    assert verify_password("WrongPassword", hashed) is False


def test_verify_password_with_naive_locked_until_raises_typed_error():
    """A naive locked_until must raise a TokenlyError, never a raw TypeError (#21)."""
    plain = "SecurePassword123!"
    hashed = hash_password(plain)
    naive_lock = datetime.now() + timedelta(minutes=5)  # intentionally tz-naive

    with pytest.raises(InvalidCredentialsError, match="locked_until") as exc_info:
        verify_password(plain, hashed, locked_until=naive_lock)
    assert not isinstance(exc_info.value, TypeError)


def test_verify_password_with_none_hash_raises_typed_error():
    """A missing stored hash is corrupt data, not a wrong password (#22)."""
    with pytest.raises(InvalidCredentialsError, match="hash") as exc_info:
        verify_password("pw", None)
    assert not isinstance(exc_info.value, TypeError)


def test_verify_password_with_malformed_hash_raises_typed_error():
    """An undecodable stored hash is corrupt data, not a wrong password (#22)."""
    with pytest.raises(InvalidCredentialsError, match="hash") as exc_info:
        verify_password("pw", "not-an-argon2-hash")
    assert not isinstance(exc_info.value, TypeError)


def test_password_reset():
    """Test the password reset utility."""
    old_plain = "OldPassword123!"
    new_plain = "NewPassword123!"
    old_hash = hash_password(old_plain)

    # reset_password(old_hash, old_password_plain, new_password, user_id=None)
    new_hash = reset_password(old_hash, old_plain, new_plain)

    assert new_hash != old_hash
    assert verify_password(new_plain, new_hash) is True
    assert verify_password(old_plain, new_hash) is False
