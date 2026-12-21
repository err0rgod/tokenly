"""Tests for the configurable PasswordPolicy/UsernamePolicy validators."""

import dataclasses

import pytest

from tokenly_auth import (
    InvalidCredentialsError,
    PasswordPolicy,
    UsernamePolicy,
    validate_creds_structure,
    validate_password,
    validate_username,
)


def test_default_policies_accept_todays_valid_credentials():
    validate_username("nirbhay")
    validate_password("SecurePass1!")


@pytest.mark.parametrize(
    "username,message",
    [
        ("ab", "Username must be between 3 and 15 characters"),
        ("a" * 16, "Username must be between 3 and 15 characters"),
        ("nir_bhay", "Username must be alphanumeric; no special characters allowed"),
    ],
)
def test_default_username_policy_rejects_todays_invalid_usernames(username, message):
    with pytest.raises(InvalidCredentialsError, match=message):
        validate_username(username)


@pytest.mark.parametrize(
    "password,message",
    [
        ("Short1!", "Password must be at least 8 characters long"),
        ("securepass1!", "Password must contain at least one uppercase letter"),
        ("SECUREPASS1!", "Password must contain at least one lowercase letter"),
        ("SecurePass!", "Password must contain at least one digit"),
        ("SecurePass1", "Password must contain at least one special character"),
    ],
)
def test_default_password_policy_rejects_todays_invalid_passwords(password, message):
    with pytest.raises(InvalidCredentialsError, match=message):
        validate_password(password)


def test_password_policy_require_upper_toggle():
    with pytest.raises(InvalidCredentialsError):
        validate_password("securepass1!")
    validate_password("securepass1!", PasswordPolicy(require_upper=False))


def test_password_policy_require_lower_toggle():
    with pytest.raises(InvalidCredentialsError):
        validate_password("SECUREPASS1!")
    validate_password("SECUREPASS1!", PasswordPolicy(require_lower=False))


def test_password_policy_require_digit_toggle():
    with pytest.raises(InvalidCredentialsError):
        validate_password("SecurePass!")
    validate_password("SecurePass!", PasswordPolicy(require_digit=False))


def test_password_policy_require_symbol_toggle():
    with pytest.raises(InvalidCredentialsError):
        validate_password("SecurePass1")
    validate_password("SecurePass1", PasswordPolicy(require_symbol=False))


def test_password_policy_min_length_configurable():
    with pytest.raises(InvalidCredentialsError):
        validate_password("Ab1!")
    validate_password("Ab1!", PasswordPolicy(min_length=4))


def test_password_policy_min_length_message_uses_configured_value():
    with pytest.raises(InvalidCredentialsError, match="Password must be at least 20 characters"):
        validate_password("SecurePass1!", PasswordPolicy(min_length=20))


def test_password_policy_custom_symbol_chars():
    validate_password("SecurePass1~", PasswordPolicy(symbol_chars="~"))
    with pytest.raises(InvalidCredentialsError, match="special character"):
        validate_password("SecurePass1!", PasswordPolicy(symbol_chars="~"))


def test_username_policy_allowed_chars_extra():
    policy = UsernamePolicy(allowed_chars="alnum_-")
    validate_username("nir_bhay-2", policy)
    with pytest.raises(InvalidCredentialsError, match="alphanumeric"):
        validate_username("nir_bhay")
    with pytest.raises(InvalidCredentialsError, match="alphanumeric"):
        validate_username("nir bhay", policy)


def test_username_policy_lengths_configurable():
    policy = UsernamePolicy(min_length=2, max_length=20)
    validate_username("ab", policy)
    validate_username("a" * 20, policy)
    with pytest.raises(InvalidCredentialsError, match="between 2 and 20"):
        validate_username("a" * 21, policy)


def test_validate_password_collects_every_violation_in_one_error():
    # "short" fails length, uppercase, digit, and symbol rules (has lowercase).
    with pytest.raises(InvalidCredentialsError) as exc_info:
        validate_password("short")
    message = str(exc_info.value)
    assert "Password must be at least 8 characters long" in message
    assert "Password must contain at least one uppercase letter" in message
    assert "Password must contain at least one digit" in message
    assert "Password must contain at least one special character" in message
    assert "lowercase letter" not in message


def test_validate_username_collects_every_violation_in_one_error():
    with pytest.raises(InvalidCredentialsError) as exc_info:
        validate_username("a!")
    message = str(exc_info.value)
    assert "Username must be between 3 and 15 characters" in message
    assert "Username must be alphanumeric; no special characters allowed" in message


def test_validate_password_empty_reports_rule_failures_not_crash():
    with pytest.raises(InvalidCredentialsError, match="Password must be at least 8 characters"):
        validate_password("")
    with pytest.raises(InvalidCredentialsError, match="Password must be at least 8 characters"):
        validate_password(None)


def test_validate_username_empty_reports_rule_failures_not_crash():
    with pytest.raises(InvalidCredentialsError, match="Username must be between 3 and 15"):
        validate_username("")
    with pytest.raises(InvalidCredentialsError, match="Username must be between 3 and 15"):
        validate_username(None)


def test_policies_are_frozen_dataclasses():
    with pytest.raises(dataclasses.FrozenInstanceError):
        PasswordPolicy().min_length = 4
    with pytest.raises(dataclasses.FrozenInstanceError):
        UsernamePolicy().min_length = 2


@validate_creds_structure
def register(username: str, password: str):
    return "ok"


def test_decorator_behavior_unchanged():
    assert register("nirbhay", "SecurePass1!") == "ok"
    with pytest.raises(InvalidCredentialsError, match="Username and password are required"):
        register("", "SecurePass1!")
    with pytest.raises(InvalidCredentialsError, match="Username and password are required"):
        register("nirbhay", "")
    with pytest.raises(InvalidCredentialsError, match="^Password must contain at least one digit$"):
        register("nirbhay", "SecurePass!")


def test_decorator_joins_multiple_password_failures():
    with pytest.raises(InvalidCredentialsError) as exc_info:
        register("nirbhay", "short")
    message = str(exc_info.value)
    assert "Password must be at least 8 characters long" in message
    assert "Password must contain at least one uppercase letter" in message
