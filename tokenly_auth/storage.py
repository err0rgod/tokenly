"""
Storage protocols for tokenly-auth (PEP 544).

tokenly-auth contains no database code. Callers implement these
``typing.Protocol`` contracts over their own backend (Redis, SQL, MongoDB,
Memcached, whatever) and pass the object in; the library only duck-types
against the methods described here. A small in-memory reference store is
included for tests and demos - it is NOT for production use.
"""

import threading
import time
from typing import Optional, Protocol, runtime_checkable


@runtime_checkable
class RateLimitStore(Protocol):
    """Persistence contract for rate limit counters.

    PEP 544 protocol: implement these two methods over any storage backend
    and the object works with :class:`tokenly_auth.RateLimiter`. The method
    names mirror the Redis commands of the same name.

    A store may additionally implement ``ttl(key) -> Optional[int]`` returning
    the seconds until ``key`` expires (``None`` when unknown). The rate
    limiter uses it, when present, to report accurate reset times; otherwise
    it falls back to the configured window.

    Atomicity:
        :meth:`tokenly_auth.RateLimiter.check` (and ``check_limit``) calls
        ``incr(key)`` and then ``expire(key, window)`` as two SEPARATE store
        calls. On a network backend (Redis et al.) a crash or connection
        drop between them leaves a counter key with no TTL, permanently
        counting against that identifier until it is cleaned up manually.
        Implementations SHOULD therefore make the increment-with-expiry
        sequence atomic - for Redis, ``SET key 1 EX window NX`` followed by
        ``INCR key``, or a Lua script running both commands server-side. The
        bundled :class:`InMemoryRateLimitStore` makes the pair atomic with a
        ``threading.Lock`` (single process only).
    """

    def incr(self, key: str) -> int:
        """Increment the counter stored at ``key``.

        Args:
            key (str): Counter key, e.g. ``ratelimit:login:1.2.3.4``.

        Returns:
            int: The new counter value (1 on the first hit of a window).
        """
        ...

    def expire(self, key: str, seconds: int) -> None:
        """Set ``key`` to be removed after ``seconds`` seconds.

        Args:
            key (str): Counter key.
            seconds (int): Time to live in seconds.
        """
        ...


@runtime_checkable
class RevocationStore(Protocol):
    """Persistence contract for revoked token identifiers.

    PEP 544 protocol: implement over any storage backend (Redis set, SQL
    table, MongoDB collection, ...) to answer "has this token been revoked?".
    """

    def is_revoked(self, jti: str) -> bool:
        """Check whether the token identified by ``jti`` has been revoked.

        Args:
            jti (str): The token's unique identifier (JWT ``jti`` claim).

        Returns:
            bool: True when the token is revoked and must be rejected.
        """
        ...


class InMemoryRateLimitStore:
    """Dict-based :class:`RateLimitStore` with real time-based expiry.

    Reference implementation for tests and demos - NOT for production.
    Counters live in a single process, memory growth is unbounded, and state
    is lost on restart; production deployments should implement
    :class:`RateLimitStore` over a shared backend such as Redis.

    Expiry uses ``time.monotonic`` and is enforced lazily: expired keys are
    purged the next time they are touched via :meth:`incr` or :meth:`ttl`.

    All reads and writes of the counter and expiry maps are guarded by a
    ``threading.Lock``, so concurrent threads in one process cannot corrupt
    state or interleave an ``incr``/``expire`` pair.
    """

    def __init__(self) -> None:
        """Initializes an empty store."""
        self._lock = threading.Lock()
        self._counters: dict = {}
        self._expires_at: dict = {}

    def incr(self, key: str) -> int:
        """Increment the counter stored at ``key``.

        Args:
            key (str): Counter key.

        Returns:
            int: The new counter value, reset to 1 once the previous
                window has expired.
        """
        with self._lock:
            self._purge_if_expired(key)
            self._counters[key] = self._counters.get(key, 0) + 1
            return self._counters[key]

    def expire(self, key: str, seconds: int) -> None:
        """Set ``key`` to be removed after ``seconds`` seconds.

        Args:
            key (str): Counter key.
            seconds (int): Time to live in seconds.
        """
        with self._lock:
            self._expires_at[key] = time.monotonic() + seconds

    def ttl(self, key: str) -> Optional[int]:
        """Return the seconds until ``key`` expires.

        Args:
            key (str): Counter key.

        Returns:
            Optional[int]: Whole seconds remaining (rounded up), or None when
                the key is unknown, already expired, or has no expiry set.
        """
        with self._lock:
            self._purge_if_expired(key)
            expires_at = self._expires_at.get(key)
            if expires_at is None:
                return None
            remaining = expires_at - time.monotonic()
            if remaining <= 0:
                return None
            return int(remaining) + 1

    def _purge_if_expired(self, key: str) -> None:
        """Drop ``key`` when its expiry time has passed.

        Must only be called with ``self._lock`` held; it mutates state
        without acquiring the lock itself.
        """
        expires_at = self._expires_at.get(key)
        if expires_at is not None and time.monotonic() >= expires_at:
            self._counters.pop(key, None)
            self._expires_at.pop(key, None)
