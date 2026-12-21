"""
Framework-neutral HTTP helpers for tokenly-auth.

These utilities depend on nothing outside the standard library and import no
web framework: pass in raw header values and get back plain data, or a typed
:class:`tokenly_auth.TokenlyError` subclass when the input is unusable. No I/O
happens anywhere in this module.
"""

from typing import Optional

from tokenly_auth.exceptions import InvalidTokenError


def extract_bearer_token(header: Optional[str]) -> str:
    """Extract the token from an HTTP ``Authorization`` header.

    The scheme is matched case-insensitively and extra whitespace around or
    between the parts is tolerated, so ``"  BeArEr   abc  "`` yields ``"abc"``.
    The token itself is returned unchanged.

    Args:
        header (str, optional): Raw value of the ``Authorization`` header, e.g.
            ``"Bearer eyJhbGciOi..."``. May be None when the request carried no
            such header.

    Returns:
        str: The token portion of the header.

    Raises:
        InvalidTokenError: If the header is missing or empty, the scheme is not
            ``Bearer``, or no token (or extra trailing content) follows the
            scheme.
    """
    if not header or not header.strip():
        raise InvalidTokenError("Authorization header is missing")

    parts = header.split()

    if parts[0].lower() != "bearer":
        raise InvalidTokenError("Unsupported authorization scheme")

    if len(parts) < 2:
        raise InvalidTokenError("Bearer token is missing")

    if len(parts) > 2:
        raise InvalidTokenError("Malformed authorization header")

    return parts[1]
