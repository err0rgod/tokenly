"""Tests for the require_auth decorator."""

import warnings

import pytest

from tokenly_auth import RevokedTokenError, TokenHandler, require_auth

SECRET = "unit-test-secret-key-long-enough-for-hs256"


@pytest.fixture()
def handler():
    return TokenHandler(SECRET_KEY=SECRET)


@pytest.fixture()
def token(handler):
    return handler.create_jwt(sub="user-42")["access_token"]


def test_passes_payload_to_wrapped_function(handler, token):
    @require_auth(jwt_handler=handler)
    def route(payload, suffix=""):
        return payload["sub"] + suffix

    assert route(token, suffix="!") == "user-42!"


def test_rejects_missing_token(handler):
    @require_auth(jwt_handler=handler)
    def route(payload):  # pragma: no cover - never reached
        return payload

    with pytest.raises(ValueError, match="Authentication token is missing"):
        route("")


def test_rejects_invalid_token(handler):
    @require_auth(jwt_handler=handler)
    def route(payload):  # pragma: no cover - never reached
        return payload

    with pytest.raises(ValueError, match="Invalid Token"):
        route("not.a.jwt")


def test_rejects_token_signed_with_another_key(token):
    other = TokenHandler(SECRET_KEY="a-completely-different-secret-key-value")

    @require_auth(jwt_handler=other)
    def route(payload):  # pragma: no cover - never reached
        return payload

    with pytest.raises(ValueError, match="Invalid Token"):
        route(token)


def test_rejects_revoked_token(handler, token):
    @require_auth(jwt_handler=handler, is_revoked=lambda payload: True)
    def route(payload):  # pragma: no cover - never reached
        return payload

    with pytest.raises(ValueError, match="Token has been revoked"):
        route(token)


def test_preserves_function_metadata(handler):
    @require_auth(jwt_handler=handler)
    def my_route(payload):
        """Docstring survives."""
        return payload

    assert my_route.__name__ == "my_route"
    assert my_route.__doc__ == "Docstring survives."


# ---------------------------------------------------------------------------
# 1.x positional compatibility
# ---------------------------------------------------------------------------


def test_positional_true_routes_to_legacy_isBlacklisted(handler, token):
    """1.x style `require_auth(handler, True)` must warn and reject, not TypeError."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")

        @require_auth(handler, True)
        def route(payload):  # pragma: no cover - never reached
            return payload

    hits = [w for w in caught if issubclass(w.category, DeprecationWarning)]
    assert len(hits) == 1
    assert "is_revoked" in str(hits[0].message)
    assert hits[0].filename == __file__

    with pytest.raises(RevokedTokenError, match="Token has been revoked"):
        route(token)


def test_positional_false_behaves_like_legacy_default(handler, token):
    """1.x style `require_auth(handler, False)` silently keeps authenticating."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")

        @require_auth(handler, False)
        def route(payload):
            return payload["sub"]

    assert route(token) == "user-42"
    assert [w for w in caught if issubclass(w.category, DeprecationWarning)] == []
