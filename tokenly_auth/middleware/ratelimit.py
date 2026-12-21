"""
Module for implementing rate limiting.
Provides a storage-agnostic rate limiter that can be used to prevent
brute-force attacks or API abuse.
"""

import logging
import warnings
from dataclasses import dataclass
from typing import Dict

from tokenly_auth.exceptions import RateLimitExceeded
from tokenly_auth.storage import RateLimitStore

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RateLimitResult:
    """
    Outcome of a single rate limit check.

    Attributes:
        allowed (bool): True when the request is within the limit.
        limit (int): Maximum number of requests allowed within the window.
        used (int): Requests consumed in the current window, including this one.
        remaining (int): Requests still available in the window; never negative.
        reset_after (int): Seconds until the current window expires.
        key (str): Storage key the counter lives under
            (``ratelimit:{action}:{identifier}``).
    """

    allowed: bool
    limit: int
    used: int
    remaining: int
    reset_after: int
    key: str

    def headers(self) -> Dict[str, str]:
        """
        Renders the result as HTTP rate limit headers.

        ``X-RateLimit-Reset`` is deliberately rendered as seconds-until-reset
        (delta-seconds, duplicating ``Retry-After``), matching the shape
        mandated by the issue specification - not the epoch timestamp the
        IETF rate-limit header draft uses. Callers serving generic clients
        that parse ``Reset`` as an epoch should render their own header from
        ``reset_after``.

        Returns:
            Dict[str, str]: ``{"X-RateLimit-Limit": ..., "X-RateLimit-Remaining": ...,
                "X-RateLimit-Reset": ...}`` with string values, plus
                ``"Retry-After"`` (equal to ``reset_after``) when the request
                was not allowed.
        """
        headers = {
            "X-RateLimit-Limit": str(self.limit),
            "X-RateLimit-Remaining": str(self.remaining),
            "X-RateLimit-Reset": str(self.reset_after),
        }
        if not self.allowed:
            headers["Retry-After"] = str(self.reset_after)
        return headers


class RateLimiter:
    """
    Implements a simple rate limiting mechanism against a :class:`RateLimitStore`.

    The storage backend is duck-typed at runtime: any object implementing the
    ``incr``/``expire`` methods of :class:`tokenly_auth.storage.RateLimitStore`
    works, regardless of inheritance.

    Attributes:
        storage (RateLimitStore): The storage backend for rate limit counters.
        max_requests (int): Maximum number of allowed requests within the window.
        window (int): Time window in seconds for the rate limit.
    """

    def __init__(self, storage_client: RateLimitStore, max_requests: int = 10, window: int = 60):
        """
        Initializes the RateLimiter.

        Args:
            storage_client (RateLimitStore): Backend for storing rate limit
                counters (e.g., Redis or a custom RateLimitStore implementation).
            max_requests (int, optional): Max requests allowed. Defaults to 10.
            window (int, optional): Time window in seconds. Defaults to 60.
        """
        self.storage = storage_client
        self.max_requests = max_requests
        self.window = window

    @property
    def maxRequests(self) -> int:
        """
        Deprecated alias for :attr:`max_requests`.

        .. deprecated:: 2.0.0
            Use :attr:`max_requests` instead; reading or writing this attribute
            emits a ``DeprecationWarning`` and it will be removed in a future
            major release.
        """
        warnings.warn(
            "RateLimiter.maxRequests is deprecated, use max_requests instead",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.max_requests

    @maxRequests.setter
    def maxRequests(self, value: int) -> None:
        """
        Deprecated writable alias for :attr:`max_requests`.

        The 1.x attribute was assignable, so assignment keeps working through
        the deprecation cycle: it warns once and updates ``max_requests``.

        .. deprecated:: 2.0.0
            Assign to :attr:`max_requests` instead.
        """
        warnings.warn(
            "RateLimiter.maxRequests is deprecated, use max_requests instead",
            DeprecationWarning,
            stacklevel=2,
        )
        self.max_requests = value

    def check(self, identifier: str, action: str = "login") -> RateLimitResult:
        """
        Checks the rate limit for an identifier and action without raising.

        Increments the counter exactly like :meth:`check_limit` (setting the
        expiry on the first hit of a window) and reports the outcome as a
        value object. ``reset_after`` comes from the store's ``ttl(key)`` when
        the store provides a usable value, and falls back to the configured
        window otherwise. This method never raises for limit excess.

        Args:
            identifier (str): Unique identifier for the client (e.g., IP address
                or username).
            action (str, optional): The action being rate limited. Defaults to
                "login".

        Returns:
            RateLimitResult: The outcome of the check; ``allowed`` is False
                once the limit is exceeded.
        """
        key = f"ratelimit:{action}:{identifier}"

        # Increment the counter in storage
        used = self.storage.incr(key)

        # Set expiration on the first request in a new window
        if used == 1:
            self.storage.expire(key, self.window)

        remaining = max(self.max_requests - used, 0)
        allowed = used <= self.max_requests

        reset_after = self.window
        store_ttl = getattr(self.storage, "ttl", None)
        if callable(store_ttl):
            ttl = store_ttl(key)
            if isinstance(ttl, int) and ttl > 0:
                reset_after = ttl

        if not allowed:
            logger.warning(f"Rate Limit exceeded by {identifier}.")

        return RateLimitResult(
            allowed=allowed,
            limit=self.max_requests,
            used=used,
            remaining=remaining,
            reset_after=reset_after,
            key=key,
        )

    def check_limit(self, identifier: str, action: str = "login") -> int:
        """
        Checks if the rate limit has been exceeded for a specific identifier and action.

        Args:
            identifier (str): Unique identifier for the client (e.g., IP address or username).
            action (str, optional): The action being rate limited. Defaults to "login".

        Returns:
            int: The current request count for the identifier.

        Raises:
            RateLimitExceeded: If the rate limit has been exceeded. The error's
                ``retry_after`` attribute carries the limiter's window in seconds.
        """
        result = self.check(identifier, action)

        if not result.allowed:
            raise RateLimitExceeded(
                f"Rate limit exceeded. Try again in {self.window} seconds",
                retry_after=self.window,
            )

        return result.used
