"""
Configurable credential policies for tokenly-auth.

:class:`PasswordPolicy` and :class:`UsernamePolicy` are frozen value objects
describing the structural rules a credential must satisfy. :func:`validate_password`
and :func:`validate_username` evaluate EVERY rule, collect every violation, and
raise a single :class:`InvalidCredentialsError` whose message lists them all.

The default policies reproduce the exact rules - and the exact messages - that
:class:`tokenly_auth.validate_creds_structure` has always enforced, so existing
integrations keep behaving byte-identically while new code can relax or tighten
individual rules. No I/O happens anywhere in this module.
"""

from dataclasses import dataclass
from typing import Optional

from tokenly_auth.exceptions import InvalidCredentialsError

#: Special characters accepted by the default :class:`PasswordPolicy`.
#: Matches the set historically enforced by ``validate_creds_structure``.
DEFAULT_SYMBOL_CHARS = "!@#$%^&*()-_=+[]{}|;:,.<>?/"


@dataclass(frozen=True)
class PasswordPolicy:
    """Structural rules a password must satisfy.

    Attributes:
        min_length (int): Minimum number of characters. Defaults to 8.
        require_upper (bool): Require at least one uppercase letter. Defaults to True.
        require_lower (bool): Require at least one lowercase letter. Defaults to True.
        require_digit (bool): Require at least one decimal digit. Defaults to True.
        require_symbol (bool): Require at least one character from ``symbol_chars``.
            Defaults to True.
        symbol_chars (str): The set of characters considered "special".
            Defaults to ``DEFAULT_SYMBOL_CHARS``.
    """

    min_length: int = 8
    require_upper: bool = True
    require_lower: bool = True
    require_digit: bool = True
    require_symbol: bool = True
    symbol_chars: str = DEFAULT_SYMBOL_CHARS


@dataclass(frozen=True)
class UsernamePolicy:
    """Structural rules a username must satisfy.

    Attributes:
        min_length (int): Minimum number of characters. Defaults to 3.
        max_length (int): Maximum number of characters. Defaults to 15.
        allowed_chars (str): Character-class spec. The token ``"alnum"`` stands
            for every alphanumeric character; every OTHER character in the
            string is additionally allowed verbatim. For example ``"alnum_-"``
            (the default is ``"alnum"``) also permits underscores and hyphens.
    """

    min_length: int = 3
    max_length: int = 15
    allowed_chars: str = "alnum"


def _username_charset_message(policy: UsernamePolicy) -> str:
    """Build the charset-rule message for a username policy.

    The default policy yields the historic message byte-for-byte; policies that
    allow extra characters name them so the error stays accurate.
    """
    extra = policy.allowed_chars.replace("alnum", "")
    if not extra:
        return "Username must be alphanumeric; no special characters allowed"
    return f"Username must be alphanumeric; only these special characters are allowed: {extra}"


def validate_username(username: Optional[str], policy: Optional[UsernamePolicy] = None) -> None:
    """Validate a username against every rule of a :class:`UsernamePolicy`.

    All rules are evaluated and every violation is collected; on failure a
    single error listing each failed rule is raised. An empty or None username
    reports rule violations instead of crashing - the "credentials are
    required" semantics remain the decorator's job.

    Args:
        username (str, optional): The username to validate. None is treated as "".
        policy (UsernamePolicy, optional): The rules to enforce. Defaults to
            :class:`UsernamePolicy` with its secure defaults.

    Raises:
        InvalidCredentialsError: If one or more rules are violated. The message
            joins every failed rule.
    """
    policy = policy if policy is not None else UsernamePolicy()
    username = username if username is not None else ""

    violations = []

    if len(username) < policy.min_length or len(username) > policy.max_length:
        violations.append(
            f"Username must be between {policy.min_length} and {policy.max_length} characters"
        )

    extra = policy.allowed_chars.replace("alnum", "")
    if not all(char.isalnum() or char in extra for char in username):
        violations.append(_username_charset_message(policy))

    if violations:
        raise InvalidCredentialsError(". ".join(violations))


def validate_password(password: Optional[str], policy: Optional[PasswordPolicy] = None) -> None:
    """Validate a password against every rule of a :class:`PasswordPolicy`.

    All rules are evaluated and every violation is collected; on failure a
    single error listing each failed rule is raised. An empty or None password
    reports rule violations instead of crashing - the "credentials are
    required" semantics remain the decorator's job.

    Args:
        password (str, optional): The password to validate. None is treated as "".
        policy (PasswordPolicy, optional): The rules to enforce. Defaults to
            :class:`PasswordPolicy` with its secure defaults.

    Raises:
        InvalidCredentialsError: If one or more rules are violated. The message
            joins every failed rule.
    """
    policy = policy if policy is not None else PasswordPolicy()
    password = password if password is not None else ""

    violations = []

    if len(password) < policy.min_length:
        violations.append(f"Password must be at least {policy.min_length} characters long")

    if policy.require_upper and not any(char.isupper() for char in password):
        violations.append("Password must contain at least one uppercase letter")

    if policy.require_lower and not any(char.islower() for char in password):
        violations.append("Password must contain at least one lowercase letter")

    if policy.require_digit and not any(char.isdigit() for char in password):
        violations.append("Password must contain at least one digit")

    if policy.require_symbol and not any(char in policy.symbol_chars for char in password):
        violations.append("Password must contain at least one special character")

    if violations:
        raise InvalidCredentialsError(". ".join(violations))
