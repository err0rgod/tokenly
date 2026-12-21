"""
Middleware module providing authentication decorators for protecting API endpoints.
Integrates with JWTHandler and an optional revocation callback to verify access tokens.
"""

from functools import wraps
from typing import Callable, Optional
import warnings

from tokenly_auth.tokens.jwt import JWTHandler
from tokenly_auth.exceptions import InvalidTokenError, RevokedTokenError
import logging

logger = logging.getLogger(__name__)


def require_auth(
    jwt_handler: JWTHandler,
    is_revoked: Optional[Callable[[dict], bool]] = None,
    isBlacklisted: Optional[bool] = False,
):
    """
    Decorator to enforce JWT authentication on a function.

    Verifies the provided JWT token using the jwt_handler. Revocation can be
    checked two ways: the canonical ``is_revoked`` callback, which is passed
    through to ``jwt_handler.verify_jwt`` and receives the decoded payload, or
    the deprecated ``isBlacklisted`` flag.

    Args:
        jwt_handler (JWTHandler): Instance of JWTHandler to verify tokens.
        is_revoked (callable, optional): ``is_revoked(payload) -> bool`` checked
            against the decoded payload; truthy means the token was revoked.
            Stays optional forever - None (the default) skips the check.
        isBlacklisted (bool, optional): Deprecated flag; when True every token
            is rejected as revoked. Defaults to False.

            .. deprecated:: 2.0.0
                Use ``is_revoked`` instead; passing a truthy value emits a
                ``DeprecationWarning`` and support will be removed in a future
                major release.

    Returns:
        Callable: The decorated function that requires authentication.

    Raises:
        InvalidTokenError: If the authentication token is missing.
        RevokedTokenError: If the token has been revoked.

    Note:
        1.x passed the legacy flag positionally (``require_auth(handler, True)``).
        A non-callable value in the ``is_revoked`` slot is treated as that legacy
        positional ``isBlacklisted`` flag and follows the deprecation path, so
        positional callers keep working instead of failing at request time.
    """
    # 1.x positional compatibility: a non-callable value in the is_revoked slot
    # is really the legacy isBlacklisted flag passed positionally.
    if is_revoked is not None and not callable(is_revoked):
        isBlacklisted = is_revoked
        is_revoked = None

    if isBlacklisted:
        warnings.warn(
            "isBlacklisted is deprecated, use the is_revoked callback instead",
            DeprecationWarning,
            stacklevel=2,
        )

    def decorator(func):
        @wraps(func)
        def wrapper(token: str, *args, **kwargs):
            """
            Wrapper function that performs the authentication check.

            Args:
                token (str): The JWT access token from the request.
                *args: Variable length argument list for the decorated function.
                **kwargs: Arbitrary keyword arguments for the decorated function.

            Returns:
                Any: The result of the decorated function if authentication succeeds.
            """
            logger.info("Initiated authentication check")
            if not token:
                logger.warning("Authentication token missing")
                raise InvalidTokenError("Authentication token is missing")

            # Verify and decode JWT (revocation callback is checked inside verify_jwt)
            if is_revoked is not None:
                payload = jwt_handler.verify_jwt(token, is_revoked=is_revoked)
            else:
                payload = jwt_handler.verify_jwt(token)

            # Legacy flag: reject every token as revoked
            if isBlacklisted:
                logger.warning("Token was revoked.")
                raise RevokedTokenError("Token has been revoked")

            # Pass the decoded payload to the original function
            return func(payload, *args, **kwargs)

        return wrapper

    return decorator
