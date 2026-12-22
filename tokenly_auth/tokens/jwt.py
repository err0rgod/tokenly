"""
Module for handling JSON Web Token (JWT) generation and verification.
Provides functionality for creating access tokens and refresh session objects.
"""

from typing import Callable, Optional, Union
import jwt
from datetime import datetime, timedelta, timezone
import uuid
import logging
import secrets

from tokenly_auth.exceptions import (
    ExpiredTokenError,
    InsufficientScopeError,
    InvalidTokenError,
    RevokedTokenError,
)

logger = logging.getLogger(__name__)

# Claims managed by this module. ``extra_claims`` must never overwrite them.
RESERVED_CLAIMS = frozenset({"sub", "jti", "iat", "exp", "iss", "aud", "nbf", "scopes", "roles"})


class JWTHandler:
    """
    Handles JWT operations including creation and verification.

    Attributes:
        SECRET_KEY (str): The secret key used for signing and verifying tokens.
        algorithm (str): The algorithm used for JWT encoding/decoding (default: "HS256").
    """

    def __init__(self, SECRET_KEY: str, algorithm: Optional[str] = "HS256") -> None:
        """
        Initializes the JWTHandler with security credentials.

        Args:
            SECRET_KEY (str): Secret key for JWT.
            algorithm (str, optional): JWT signing algorithm. Defaults to "HS256".
        """
        self.SECRET_KEY = SECRET_KEY
        self.algorithm = algorithm

    def create_jwt(
        self,
        sub: str,
        jwt_mins: int = 15,
        refresh_days: int = 7,
        issuer: Optional[str] = None,
        audience: Optional[str] = None,
        not_before: Optional[Union[datetime, timedelta]] = None,
        scopes: Optional[list] = None,
        roles: Optional[list] = None,
        extra_claims: Optional[dict] = None,
    ) -> dict:
        """
        Generates access and refresh tokens.

        Collision policy: ``extra_claims`` must not contain any reserved claim
        (sub, jti, iat, exp, iss, aud, nbf, scopes, roles). A collision raises
        InvalidTokenError instead of silently overwriting a registered claim.

        Args:
            sub (str): Unique identifier for the user.
            jwt_mins (int, optional): Access token validity in minutes.
            refresh_days (int, optional): Refresh token validity in days.
            issuer (str, optional): Value for the ``iss`` claim.
            audience (str, optional): Value for the ``aud`` claim. Note that a
                token minted with ``audience`` fails ``verify_jwt`` with
                InvalidTokenError("Invalid audience") unless the same audience
                value is passed to ``verify_jwt``. This is PyJWT's secure
                default and intentional.
            not_before (datetime | timedelta, optional): Value for the ``nbf`` claim.
                A timedelta is relative to now; a datetime is used as-is.
            scopes (list[str], optional): Granted scopes, emitted as the ``scopes`` claim.
            roles (list[str], optional): Granted roles, emitted as the ``roles`` claim.
            extra_claims (dict, optional): Additional custom claims merged into the payload.

        Returns:
            dict: Contains 'access_token' and 'refresh_token' and 'refresh_days'.

        Raises:
            InvalidTokenError: If ``extra_claims`` collides with a reserved claim.
        """
        # Using UTC for global consistency
        now = datetime.now(timezone.utc)

        # JWT Payload structure
        exp = timedelta(minutes=jwt_mins)
        jti = str(uuid.uuid4())
        data = {
            "sub": sub,
            "jti": jti,
            "iat": now,
            "exp": now + exp,
        }

        if issuer is not None:
            data["iss"] = issuer
        if audience is not None:
            data["aud"] = audience
        if not_before is not None:
            data["nbf"] = now + not_before if isinstance(not_before, timedelta) else not_before
        if scopes is not None:
            data["scopes"] = list(scopes)
        if roles is not None:
            data["roles"] = list(roles)

        if extra_claims:
            collisions = RESERVED_CLAIMS & extra_claims.keys()
            if collisions:
                logger.warning("extra_claims collides with reserved claims: %s", sorted(collisions))
                raise InvalidTokenError(
                    f"extra_claims must not overwrite reserved claims: {sorted(collisions)}"
                )
            data.update(extra_claims)

        # Encode Access Token
        access_token = jwt.encode(data, self.SECRET_KEY, algorithm=self.algorithm)

        # Generate Refresh Token
        raw_refresh_token = secrets.token_urlsafe(64)

        return {
            "access_token": access_token,
            "refresh_token": raw_refresh_token,
            "refresh_days": refresh_days,
        }

    def verify_jwt(
        self,
        token: str,
        audience: Optional[str] = None,
        issuer: Optional[str] = None,
        required_scopes: Optional[list] = None,
        required_roles: Optional[list] = None,
        is_revoked: Optional[Callable[[dict], bool]] = None,
        leeway: Optional[float] = None,
    ) -> dict:
        """
        Verifies and decodes a JWT access token.

        ``audience`` and ``issuer`` are passed straight to ``jwt.decode`` and are
        enforced natively by PyJWT. ``required_scopes`` and ``required_roles``
        are checked against the ``scopes`` and ``roles`` claims after decoding;
        both use InsufficientScopeError (scopes and roles are both authorization
        grants, so a single error type covers them). ``is_revoked`` is an
        optional callback receiving the decoded payload; it stays optional
        forever - pass None (the default) to skip revocation checks.

        Args:
            token (str): The encoded JWT token string.
            audience (str, optional): Expected ``aud`` value. Defaults to None.
                A token minted with an ``aud`` claim fails verification with
                InvalidTokenError("Invalid audience") unless the same audience
                value is passed here. This is PyJWT's secure default and
                intentional.
            issuer (str, optional): Expected ``iss`` value. Defaults to None.
            required_scopes (list[str], optional): Scopes the token must carry.
            required_roles (list[str], optional): Roles the token must carry.
            is_revoked (callable, optional): ``is_revoked(payload) -> bool``.
                Truthy means the token has been revoked. Defaults to None.
            leeway (float, optional): Seconds of clock-skew tolerance applied
                to the ``exp``, ``nbf`` and ``iat`` claims, e.g. 30 for
                distributed deployments. Defaults to None, which keeps strict
                checking (PyJWT's default of 0 seconds).

        Returns:
            dict: The decoded token payload.

        Raises:
            ExpiredTokenError: If the token has expired.
            InvalidTokenError: If the token is invalid, has the wrong audience
                or issuer, or is not yet valid.
            InsufficientScopeError: If required scopes or roles are missing.
            RevokedTokenError: If ``is_revoked`` reports the token as revoked.
        """
        try:
            decoded = jwt.decode(
                token,
                self.SECRET_KEY,
                algorithms=[self.algorithm],
                audience=audience,
                issuer=issuer,
                leeway=leeway if leeway is not None else 0,
            )
        except jwt.ExpiredSignatureError:
            logger.warning("Token has expired")
            raise ExpiredTokenError("Token has Expired")
        except jwt.InvalidAudienceError:
            logger.warning("Invalid audience")
            raise InvalidTokenError("Invalid audience")
        except jwt.InvalidIssuerError:
            logger.warning("Invalid issuer")
            raise InvalidTokenError("Invalid issuer")
        except jwt.ImmatureSignatureError:
            logger.warning("Token not yet valid")
            raise InvalidTokenError("Token not yet valid")
        except jwt.InvalidTokenError:
            logger.warning("Invalid Token")
            raise InvalidTokenError("Invalid Token")

        self._enforce_claims(decoded, required_scopes, "scopes")
        self._enforce_claims(decoded, required_roles, "roles")

        if is_revoked is not None and is_revoked(decoded):
            logger.warning("Token has been revoked")
            raise RevokedTokenError("Token has been revoked")

        return decoded

    @staticmethod
    def _enforce_claims(decoded: dict, required: Optional[list], claim: str) -> None:
        """
        Checks that every required grant is present in a list claim.

        Args:
            decoded (dict): The decoded token payload.
            required (list[str] | None): Grants the caller demands, or None to skip.
            claim (str): The payload claim to check ("scopes" or "roles").

        Raises:
            InsufficientScopeError: If any required grant is missing.
        """
        if required is None:
            return
        required_set = set(required)
        missing = required_set - set(decoded.get(claim, []))
        if missing:
            logger.warning("Token is missing required %s: %s", claim, sorted(missing))
            raise InsufficientScopeError(
                f"Token is missing required {claim}: {sorted(missing)}",
                required=required_set,
                missing=missing,
            )
