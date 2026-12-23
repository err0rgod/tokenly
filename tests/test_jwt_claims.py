"""Tests for JWT claims support and the is_revoked callback (issue #4)."""

from datetime import datetime, timedelta, timezone

import pytest

from tokenly_auth import (
    ExpiredTokenError,
    InsufficientScopeError,
    InvalidTokenError,
    RevokedTokenError,
    TokenHandler,
    require_auth,
)

SECRET = "unit-test-secret-key-long-enough-for-hs256"


@pytest.fixture()
def handler():
    return TokenHandler(SECRET_KEY=SECRET)


def test_extra_claims_round_trip(handler):
    tokens = handler.create_jwt(
        sub="user-1", extra_claims={"tenant": "acme", "plan": "pro", "quota": 42}
    )
    payload = handler.verify_jwt(tokens["access_token"])

    assert payload["tenant"] == "acme"
    assert payload["plan"] == "pro"
    assert payload["quota"] == 42
    # Registered claims are still present and untouched.
    assert payload["sub"] == "user-1"
    assert "jti" in payload
    assert "exp" in payload


def test_scopes_and_roles_present_in_payload(handler):
    tokens = handler.create_jwt(sub="user-1", scopes=["read", "write"], roles=["admin"])
    payload = handler.verify_jwt(tokens["access_token"])

    assert payload["scopes"] == ["read", "write"]
    assert payload["roles"] == ["admin"]


def test_extra_claims_collision_with_reserved_claim_raises(handler):
    with pytest.raises(InvalidTokenError, match="reserved claims"):
        handler.create_jwt(sub="user-1", extra_claims={"sub": "mallory"})

    with pytest.raises(InvalidTokenError, match="reserved claims"):
        handler.create_jwt(sub="user-1", extra_claims={"exp": 9999999999})


def test_create_jwt_rejects_unknown_keyword_arguments(handler):
    """Misspelled or unknown kwargs must fail loudly instead of being ignored (#23).

    create_jwt no longer swallows ``**kwargs``: ``jwt_min=5`` (a typo for
    ``jwt_mins``) used to mint a default-expiry token silently; now the
    signature itself rejects it with TypeError.
    """
    with pytest.raises(TypeError):
        handler.create_jwt(sub="user-1", jwt_min=5)

    with pytest.raises(TypeError):
        handler.create_jwt(sub="user-1", typo_param=True)


def test_wrong_audience_rejected(handler):
    token = handler.create_jwt(sub="user-1", audience="api://payments")["access_token"]

    with pytest.raises(InvalidTokenError, match="Invalid audience"):
        handler.verify_jwt(token, audience="api://other")

    payload = handler.verify_jwt(token, audience="api://payments")
    assert payload["aud"] == "api://payments"


def test_wrong_issuer_rejected(handler):
    token = handler.create_jwt(sub="user-1", issuer="https://issuer.example")["access_token"]

    with pytest.raises(InvalidTokenError, match="Invalid issuer"):
        handler.verify_jwt(token, issuer="https://evil.example")

    payload = handler.verify_jwt(token, issuer="https://issuer.example")
    assert payload["iss"] == "https://issuer.example"


def test_audience_required_but_token_has_none_maps_to_invalid_token(handler):
    """Demanding an audience the token does not carry fails closed.

    PyJWT raises MissingRequiredClaimError, which verify_jwt collapses into
    the generic "Invalid Token" - this pins that mapping.
    """
    token = handler.create_jwt(sub="user-1")["access_token"]  # no aud claim

    with pytest.raises(InvalidTokenError, match="Invalid Token"):
        handler.verify_jwt(token, audience="api://payments")


def test_issuer_required_but_token_has_none_maps_to_invalid_token(handler):
    token = handler.create_jwt(sub="user-1")["access_token"]  # no iss claim

    with pytest.raises(InvalidTokenError, match="Invalid Token"):
        handler.verify_jwt(token, issuer="https://issuer.example")


def test_missing_required_scope_raises_insufficient_scope(handler):
    token = handler.create_jwt(sub="user-1", scopes=["read"])["access_token"]

    with pytest.raises(InsufficientScopeError) as exc_info:
        handler.verify_jwt(token, required_scopes=["read", "write"])

    exc = exc_info.value
    assert exc.required == {"read", "write"}
    assert exc.missing == {"write"}
    assert "write" in str(exc)
    # Must NOT be an InvalidTokenError so callers can distinguish authz from authn.
    assert not isinstance(exc, InvalidTokenError)


def test_missing_required_role_raises_insufficient_scope(handler):
    token = handler.create_jwt(sub="user-1", roles=["viewer"])["access_token"]

    with pytest.raises(InsufficientScopeError) as exc_info:
        handler.verify_jwt(token, required_roles=["admin"])

    assert exc_info.value.missing == {"admin"}
    assert not isinstance(exc_info.value, InvalidTokenError)


def test_required_scopes_and_roles_satisfied(handler):
    token = handler.create_jwt(sub="user-1", scopes=["read"], roles=["admin"])["access_token"]

    payload = handler.verify_jwt(token, required_scopes=["read"], required_roles=["admin"])
    assert payload["sub"] == "user-1"


def test_revoked_token_via_is_revoked_callback(handler):
    token = handler.create_jwt(sub="user-1")["access_token"]

    with pytest.raises(RevokedTokenError, match="Token has been revoked"):
        handler.verify_jwt(token, is_revoked=lambda payload: True)


def test_is_revoked_callback_receives_payload(handler):
    token = handler.create_jwt(sub="user-1")["access_token"]
    seen = []

    payload = handler.verify_jwt(token, is_revoked=lambda p: seen.append(p) or False)

    assert seen == [payload]
    assert payload["sub"] == "user-1"


def test_is_revoked_is_optional(handler):
    token = handler.create_jwt(sub="user-1")["access_token"]

    payload = handler.verify_jwt(token)
    assert payload["sub"] == "user-1"


def test_future_nbf_rejected_as_not_yet_valid(handler):
    token = handler.create_jwt(sub="user-1", not_before=timedelta(minutes=5))["access_token"]

    with pytest.raises(InvalidTokenError, match="Token not yet valid"):
        handler.verify_jwt(token)


def test_past_nbf_accepted(handler):
    token = handler.create_jwt(
        sub="user-1", not_before=datetime.now(timezone.utc) - timedelta(minutes=1)
    )["access_token"]

    payload = handler.verify_jwt(token)
    assert payload["sub"] == "user-1"
    assert "nbf" in payload


def test_require_auth_accepts_non_revoked_token(handler):
    token = handler.create_jwt(sub="user-42")["access_token"]

    @require_auth(jwt_handler=handler, is_revoked=lambda payload: False)
    def route(payload):
        return payload["sub"]

    assert route(token) == "user-42"


def test_require_auth_rejects_revoked_token(handler):
    token = handler.create_jwt(sub="user-42")["access_token"]

    @require_auth(jwt_handler=handler, is_revoked=lambda payload: True)
    def route(payload):  # pragma: no cover - never reached
        return payload

    with pytest.raises(RevokedTokenError, match="Token has been revoked"):
        route(token)


def test_leeway_allows_recently_expired_token(handler):
    """An expired token still fails by default but verifies with enough leeway (#28).

    jwt_mins=-1 mints a token already 60 seconds past expiry, so the leeway
    must exceed 60 seconds; 120 covers it with margin against test timing.
    """
    token = handler.create_jwt(sub="user-1", jwt_mins=-1)["access_token"]

    with pytest.raises(ExpiredTokenError, match="Token has Expired"):
        handler.verify_jwt(token)

    payload = handler.verify_jwt(token, leeway=120)
    assert payload["sub"] == "user-1"


def test_leeway_allows_near_future_nbf(handler):
    """A near-future nbf is immature by default but passes when leeway covers the gap (#28)."""
    token = handler.create_jwt(sub="user-1", not_before=timedelta(seconds=2))["access_token"]

    with pytest.raises(InvalidTokenError, match="Token not yet valid"):
        handler.verify_jwt(token)

    payload = handler.verify_jwt(token, leeway=5)
    assert payload["sub"] == "user-1"


def test_leeway_default_is_strict(handler):
    """Omitting leeway keeps the strict pre-#28 behavior for existing callers."""
    token = handler.create_jwt(sub="user-1", jwt_mins=-1)["access_token"]

    with pytest.raises(ExpiredTokenError):
        handler.verify_jwt(token, leeway=None)
