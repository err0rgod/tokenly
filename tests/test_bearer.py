"""Tests for the framework-neutral extract_bearer_token helper."""

import pytest

from tokenly_auth import InvalidTokenError, TokenlyError, extract_bearer_token


def test_extracts_token_from_valid_header():
    assert extract_bearer_token("Bearer abc.def.ghi") == "abc.def.ghi"


@pytest.mark.parametrize("scheme", ["bearer", "BEARER", "BeArEr", "bEaReR"])
def test_scheme_is_case_insensitive(scheme):
    assert extract_bearer_token(f"{scheme} abc") == "abc"


@pytest.mark.parametrize(
    "header",
    [
        "Bearer   abc",
        "  Bearer abc",
        "Bearer abc  ",
        "  Bearer   abc  ",
        "\tBearer\tabc\t",
    ],
)
def test_extra_whitespace_is_tolerated(header):
    assert extract_bearer_token(header) == "abc"


def test_wrong_scheme_raises_invalid_token_error():
    with pytest.raises(InvalidTokenError, match="Unsupported authorization scheme"):
        extract_bearer_token("Basic xyz")


def test_none_header_raises_invalid_token_error():
    with pytest.raises(InvalidTokenError, match="Authorization header is missing"):
        extract_bearer_token(None)


def test_empty_header_raises_invalid_token_error():
    with pytest.raises(InvalidTokenError, match="Authorization header is missing"):
        extract_bearer_token("")


def test_whitespace_only_header_raises_invalid_token_error():
    with pytest.raises(InvalidTokenError, match="Authorization header is missing"):
        extract_bearer_token("   ")


def test_bearer_alone_raises_invalid_token_error():
    with pytest.raises(InvalidTokenError, match="Bearer token is missing"):
        extract_bearer_token("Bearer")


def test_bearer_with_only_whitespace_raises_invalid_token_error():
    with pytest.raises(InvalidTokenError, match="Bearer token is missing"):
        extract_bearer_token("Bearer  ")


def test_trailing_garbage_raises_invalid_token_error():
    with pytest.raises(InvalidTokenError, match="Malformed authorization header"):
        extract_bearer_token("Bearer abc def")


@pytest.mark.parametrize(
    "header",
    [None, "", "Basic xyz", "Bearer", "Bearer  ", "Bearer abc def"],
)
def test_errors_are_always_typed_tokenly_errors(header):
    with pytest.raises(InvalidTokenError) as exc_info:
        extract_bearer_token(header)
    assert isinstance(exc_info.value, TokenlyError)
