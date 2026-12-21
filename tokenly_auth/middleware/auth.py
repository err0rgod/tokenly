"""
Middleware module providing authentication decorators for protecting API endpoints.
Integrates with jwtHandler and handleJwtBlacklist to verify access tokens.
"""

from functools import wraps
from typing import Callable, Optional
from tokenly_auth.tokens.jwt import jwtHandler
from tokenly_auth.exceptions import InvalidTokenError, RevokedTokenError
import logging

logger = logging.getLogger(__name__)


def require_auth(
    jwt_handler: jwtHandler,
    isBlacklisted: Optional[bool] = False,
    is_revoked: Optional[Callable[[dict], bool]] = None,
):
    """
    Decorator to enforce JWT authentication on a function.

    Verifies the provided JWT token using the jwt_handler. Revocation can be
    checked two ways: the legacy ``isBlacklisted`` flag, or the ``is_revoked``
    callback which is passed through to ``jwt_handler.verifyJwt`` and receives
    the decoded payload.

    Args:
        jwt_handler (jwtHandler): Instance of jwtHandler to verify tokens.
        isBlacklisted (bool, optional): Legacy flag; when True every token is
            rejected as revoked. Defaults to False.
        is_revoked (callable, optional): ``is_revoked(payload) -> bool`` checked
            against the decoded payload; truthy means the token was revoked.
            Stays optional forever - None (the default) skips the check.

    Returns:
        Callable: The decorated function that requires authentication.

    Raises:
        InvalidTokenError: If the authentication token is missing.
        RevokedTokenError: If the token has been revoked.
    """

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

            # Verify and decode JWT (revocation callback is checked inside verifyJwt)
            if is_revoked is not None:
                payload = jwt_handler.verifyJwt(token, is_revoked=is_revoked)
            else:
                payload = jwt_handler.verifyJwt(token)

            # Check database for blacklisted JTI
            if isBlacklisted:
                logger.warning("Token was revoked.")
                raise RevokedTokenError("Token has been revoked")

            # Pass the decoded payload to the original function
            return func(payload, *args, **kwargs)

        return wrapper

    return decorator
