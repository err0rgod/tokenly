"""
Module for managing refresh token rotation and validation.
Ensures secure session persistence by validating refresh tokens and
enforcing rotation policies.

This module performs zero I/O: no file, database, or network access. The
caller owns persistence of RefreshSession objects. Raw tokens are never
logged - only hashes and identifiers may appear in logs.
"""

import hashlib
import hmac
import logging
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from tokenly_auth.exceptions import (
    ExpiredTokenError,
    InvalidTokenError,
    RefreshTokenReuseError,
)

logger = logging.getLogger(__name__)


def _require_aware(value: datetime, field: str) -> None:
    """Raises a typed error when a caller-supplied datetime is timezone-naive.

    Args:
        value (datetime): The datetime to validate.
        field (str): Name of the field, used in the error message.

    Raises:
        InvalidTokenError: If ``value`` lacks tzinfo; naive datetimes cannot be
            compared against the aware UTC clock used internally.
    """
    if value.tzinfo is None or value.utcoffset() is None:
        raise InvalidTokenError(
            f"{field} must be a timezone-aware UTC datetime, not a naive datetime"
        )


@dataclass
class RefreshSession:
    """
    Value object describing one refresh-token session.

    Persistence is the caller's responsibility: store ``token_hash`` (never
    ``raw_token``) alongside ``jti`` and ``family_id``.

    Attributes:
        raw_token (str): The plain-text token handed to the client exactly once.
            Excluded from ``repr(session)`` so incidental logging of a session
            can never write the live refresh token to logs.
        token_hash (str): SHA256 hex digest of ``raw_token``; safe to persist.
        jti (str): Unique identifier of this specific token generation.
        family_id (str): Identifier shared by every rotation of the same session.
        issued_at (datetime): Timezone-aware UTC creation time.
        expires_at (datetime): Timezone-aware UTC expiry time.
        sub (str, optional): Subject (user identifier) the session belongs to.
    """

    # repr=False: a secret must never appear in logs via repr/session objects.
    raw_token: str = field(repr=False)
    token_hash: str
    jti: str
    family_id: str
    issued_at: datetime
    expires_at: datetime
    sub: Optional[str] = None


class RefreshManager:
    """
    Utility for managing refresh token security operations.
    """

    def hash_refresh_token(self, raw_refresh_token: str) -> str:
        """
        Hashes a raw refresh token for secure database storage and comparison.

        Args:
            raw_refresh_token (str): The plain-text refresh token from the client.

        Returns:
            str: The SHA256 hash of the refresh token.
        """

        # Hash the incoming raw token to match against the stored hash
        token_hash = hashlib.sha256(raw_refresh_token.encode()).hexdigest()

        return token_hash

    def verify_refresh_token(self, raw_token: str, token_hash: str) -> bool:
        """
        Verifies a raw refresh token against a stored hash in constant time.

        Args:
            raw_token (str): The plain-text refresh token presented by the client.
            token_hash (str): The SHA256 hex digest previously stored.

        Returns:
            bool: True when the token matches the stored hash.
        """
        return hmac.compare_digest(self.hash_refresh_token(raw_token), token_hash)

    def new_session(self, sub: Optional[str] = None, days: int = 7) -> RefreshSession:
        """
        Creates a brand-new refresh session with its own token family.

        Args:
            sub (str, optional): Subject (user identifier). Defaults to None.
            days (int, optional): Session validity in days. Defaults to 7.

        Returns:
            RefreshSession: A fresh session; persist only ``token_hash``,
                ``jti``, ``family_id``, and the timestamps.
        """
        now = datetime.now(timezone.utc)
        raw_token = secrets.token_urlsafe(64)
        return RefreshSession(
            raw_token=raw_token,
            token_hash=self.hash_refresh_token(raw_token),
            jti=str(uuid.uuid4()),
            family_id=str(uuid.uuid4()),
            issued_at=now,
            expires_at=now + timedelta(days=days),
            sub=sub,
        )

    def rotate(
        self,
        session: RefreshSession,
        presented_raw_token: str,
        days: int = 7,
    ) -> RefreshSession:
        """
        Rotates a refresh session, returning a new session in the same family.

        The presented token is compared to the stored hash with
        ``hmac.compare_digest`` so the comparison runs in constant time.
        Reuse detection raises RefreshTokenReuseError, a direct TokenlyError
        subclass, so a generic ``except InvalidTokenError`` does not swallow
        theft detection.

        Args:
            session (RefreshSession): The session the client is rotating.
            presented_raw_token (str): The raw token the client presented.
            days (int, optional): Validity of the new session in days.
                Defaults to 7.

        Returns:
            RefreshSession: A new session with a fresh raw_token, token_hash,
                jti, issued_at, and expires_at, and the SAME family_id.

        Raises:
            RefreshTokenReuseError: If the presented token does not match the
                session's stored hash (stale or foreign token).
            ExpiredTokenError: If the session has already expired.
            InvalidTokenError: If ``session.expires_at`` is a timezone-naive
                datetime (e.g. from ``datetime.utcnow()`` or a naive database
                timestamp); it cannot be compared against the aware UTC clock.
        """
        if not hmac.compare_digest(
            self.hash_refresh_token(presented_raw_token), session.token_hash
        ):
            # Never log the raw token; the family id is enough to revoke it.
            logger.warning("Refresh token reuse detected for family %s", session.family_id)
            raise RefreshTokenReuseError("Refresh token reuse detected")

        _require_aware(session.expires_at, "RefreshSession.expires_at")
        now = datetime.now(timezone.utc)
        if now >= session.expires_at:
            logger.info("Refresh session %s has expired", session.jti)
            raise ExpiredTokenError("Refresh session has expired")

        raw_token = secrets.token_urlsafe(64)
        return RefreshSession(
            raw_token=raw_token,
            token_hash=self.hash_refresh_token(raw_token),
            jti=str(uuid.uuid4()),
            family_id=session.family_id,
            issued_at=now,
            expires_at=now + timedelta(days=days),
            sub=session.sub,
        )
