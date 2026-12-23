"""Tests for refresh-token rotation objects (issue #5)."""

import hmac
import inspect
from datetime import datetime, timedelta, timezone

import pytest

import tokenly_auth.tokens.refresh as refresh_module
from tokenly_auth import (
    ExpiredTokenError,
    InvalidTokenError,
    RefreshManager,
    RefreshSession,
    RefreshTokenReuseError,
)


@pytest.fixture()
def manager():
    return RefreshManager()


def test_new_session_fields_populated(manager):
    session = manager.new_session(sub="user-1", days=7)

    assert session.raw_token
    assert session.token_hash == manager.hash_refresh_token(session.raw_token)
    assert len(session.token_hash) == 64
    assert session.jti
    assert session.family_id
    assert session.sub == "user-1"
    # Timezone-aware datetimes, exactly `days` apart.
    assert session.issued_at.tzinfo is not None
    assert session.expires_at.tzinfo is not None
    assert session.expires_at - session.issued_at == timedelta(days=7)


def test_new_session_sub_defaults_to_none(manager):
    assert manager.new_session().sub is None


def test_session_repr_excludes_raw_token(manager):
    """A live refresh token must never reach logs via repr(session)."""
    session = manager.new_session()

    rendered = repr(session)
    assert session.raw_token not in rendered
    assert "raw_token" not in rendered
    # Non-secret fields stay visible for debuggability.
    assert session.token_hash in rendered
    assert session.family_id in rendered


def test_rotate_returns_new_object(manager):
    session = manager.new_session()
    rotated = manager.rotate(session, session.raw_token)

    assert rotated is not session
    assert rotated.raw_token != session.raw_token
    assert rotated.token_hash != session.token_hash
    assert rotated.jti != session.jti
    assert rotated.token_hash == manager.hash_refresh_token(rotated.raw_token)
    assert rotated.expires_at - rotated.issued_at == timedelta(days=7)


def test_family_id_preserved_across_rotations(manager):
    session = manager.new_session()
    current = session
    for _ in range(3):
        current = manager.rotate(current, current.raw_token)
        assert current.family_id == session.family_id


def test_rotate_with_wrong_token_raises_reuse_error(manager):
    session = manager.new_session()

    with pytest.raises(RefreshTokenReuseError):
        manager.rotate(session, "not-the-right-token")

    # Reuse detection must not be swallowed by a generic InvalidTokenError catch.
    assert not isinstance(RefreshTokenReuseError("x"), InvalidTokenError)


def test_rotate_with_stale_token_raises_reuse_error(manager):
    session = manager.new_session()
    rotated = manager.rotate(session, session.raw_token)

    # Presenting the old token against the rotated session is reuse.
    with pytest.raises(RefreshTokenReuseError):
        manager.rotate(rotated, session.raw_token)


def test_rotate_expired_session_raises_expired_error(manager):
    now = datetime.now(timezone.utc)
    expired = RefreshSession(
        raw_token="raw",
        token_hash=manager.hash_refresh_token("raw"),
        jti="jti-1",
        family_id="family-1",
        issued_at=now - timedelta(days=14),
        expires_at=now - timedelta(days=7),
    )

    with pytest.raises(ExpiredTokenError):
        manager.rotate(expired, "raw")


def test_rotate_with_naive_expires_at_raises_typed_error(manager):
    """A naive session.expires_at must raise a TokenlyError, never a raw TypeError (#21).

    Callers rehydrating sessions from naive database timestamps (e.g. SQLite
    CURRENT_TIMESTAMP) used to hit "can't compare offset-naive and offset-aware
    datetimes". The boundary now fails loudly with a typed error naming the field.
    """
    naive = datetime.now() + timedelta(days=1)  # intentionally tz-naive
    session = RefreshSession(
        raw_token="raw",
        token_hash=manager.hash_refresh_token("raw"),
        jti="jti-1",
        family_id="family-1",
        issued_at=datetime.now(timezone.utc),
        expires_at=naive,
    )

    with pytest.raises(InvalidTokenError, match="expires_at") as exc_info:
        manager.rotate(session, "raw")
    assert not isinstance(exc_info.value, TypeError)


def test_reuse_is_checked_before_expiry(manager):
    """A wrong token against an expired session reports theft, not expiry.

    The ordering is deliberate: a stale token replayed against an
    already-expired session still means someone held an old token, so the
    family-revocation signal (RefreshTokenReuseError) takes precedence.
    """
    now = datetime.now(timezone.utc)
    expired = RefreshSession(
        raw_token="raw",
        token_hash=manager.hash_refresh_token("raw"),
        jti="jti-1",
        family_id="family-1",
        issued_at=now - timedelta(days=14),
        expires_at=now - timedelta(days=7),
    )

    with pytest.raises(RefreshTokenReuseError):
        manager.rotate(expired, "definitely-not-the-token")


def test_rotate_uses_constant_time_compare(manager, monkeypatch):
    session = manager.new_session()
    calls = []
    real_compare = hmac.compare_digest

    def spy(a, b):
        calls.append((a, b))
        return real_compare(a, b)

    monkeypatch.setattr(hmac, "compare_digest", spy)

    manager.rotate(session, session.raw_token)

    assert calls == [(manager.hash_refresh_token(session.raw_token), session.token_hash)]


def test_verify_refresh_token_constant_time(manager):
    token_hash = manager.hash_refresh_token("raw-token")

    assert manager.verify_refresh_token("raw-token", token_hash) is True
    assert manager.verify_refresh_token("other-token", token_hash) is False


def test_module_performs_no_io():
    """The module must stay storage-free: no file/db/network access."""
    source = inspect.getsource(refresh_module)
    for forbidden in ("open(", "socket", "sqlite3", "requests", "urllib"):
        assert forbidden not in source
