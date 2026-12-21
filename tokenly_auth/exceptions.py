"""
Typed exception hierarchy for tokenly-auth.

Every exception raised by the library inherits from :class:`TokenlyError`, which
itself inherits from :class:`ValueError`. Existing code that catches
``ValueError`` keeps working unchanged, while new code can catch precise error
types and inspect structured attributes such as ``retry_after``.
"""

from typing import Optional


class TokenlyError(ValueError):
    """Base class for every error raised by tokenly-auth.

    Inherits from :class:`ValueError` so that legacy ``except ValueError``
    handlers remain fully backwards compatible.
    """


class InvalidTokenError(TokenlyError):
    """Raised when a token is missing, malformed, or fails signature verification."""


class ExpiredTokenError(TokenlyError):
    """Raised when a token's expiry time (``exp``) has passed."""


class RevokedTokenError(TokenlyError):
    """Raised when a token has been explicitly revoked (blacklisted)."""


class RateLimitExceeded(TokenlyError):
    """Raised when a rate limit has been exceeded.

    Attributes:
        retry_after (Optional[float]): Seconds the caller should wait before
            retrying, or ``None`` when the limiter cannot provide an estimate.
    """

    def __init__(self, message: str, retry_after: Optional[float] = None) -> None:
        """Initializes the error with a message and an optional retry delay.

        Args:
            message (str): Human-readable error description.
            retry_after (float, optional): Seconds to wait before retrying.
                Defaults to None.
        """
        super().__init__(message)
        self.retry_after = retry_after


class InvalidCredentialsError(TokenlyError):
    """Raised when credentials fail structural rules or cryptographic checks."""


class AccountLockedError(TokenlyError):
    """Raised when an account is temporarily locked after failed login attempts."""


class RefreshTokenReuseError(TokenlyError):
    """Raised when a rotated refresh token is presented again (reuse detected)."""


class ExpiredOtpError(TokenlyError):
    """Raised when a one-time password has expired and can no longer be verified."""


class InsufficientScopeError(TokenlyError):
    """Raised when a token lacks the scopes or roles required for an action.

    Attributes:
        required (Optional[set]): The full set of scopes or roles that were demanded.
        missing (Optional[set]): The subset of ``required`` the token did not carry.
    """

    def __init__(
        self,
        message: str,
        required: Optional[set] = None,
        missing: Optional[set] = None,
    ) -> None:
        """Initializes the error with a message and structured scope details.

        Args:
            message (str): Human-readable error description.
            required (set, optional): Every scope or role the caller demanded.
                Defaults to None.
            missing (set, optional): The scopes or roles absent from the token.
                Defaults to None.
        """
        super().__init__(message)
        self.required = required
        self.missing = missing
