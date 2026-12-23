from tokenly_auth.exceptions import (
    TokenlyError,
    InvalidTokenError,
    ExpiredTokenError,
    RevokedTokenError,
    RateLimitExceeded,
    InvalidCredentialsError,
    AccountLockedError,
    RefreshTokenReuseError,
    ExpiredOtpError,
    InsufficientScopeError,
)
from tokenly_auth.crypto.passwords import (
    hash_password,
    verify_password,
    reset_password,
    needs_password_rehash,
    verify_and_rehash,
)
from tokenly_auth.tokens.jwt import JWTHandler
from tokenly_auth.tokens.refresh import RefreshManager, RefreshSession
from tokenly_auth.middleware.auth import require_auth
from tokenly_auth.middleware.ratelimit import RateLimiter, RateLimitResult
from tokenly_auth.storage import InMemoryRateLimitStore, RateLimitStore, RevocationStore
from tokenly_auth.http import extract_bearer_token
from tokenly_auth.otp import OtpRecord, generate_otp, hash_otp, record_failed_attempt, verify_otp
from tokenly_auth.validators.credentials import validate_creds_structure
from tokenly_auth.validators.policies import (
    PasswordPolicy,
    UsernamePolicy,
    validate_password,
    validate_username,
)

# Standardized Naming Aliases (clean names, no deprecation warning)
TokenHandler = JWTHandler
SessionManager = RefreshManager

__version__ = "3.0.1"
__all__ = [
    "TokenlyError",
    "InvalidTokenError",
    "ExpiredTokenError",
    "RevokedTokenError",
    "RateLimitExceeded",
    "InvalidCredentialsError",
    "AccountLockedError",
    "RefreshTokenReuseError",
    "ExpiredOtpError",
    "InsufficientScopeError",
    "hash_password",
    "verify_password",
    "reset_password",
    "needs_password_rehash",
    "verify_and_rehash",
    "JWTHandler",
    "RefreshManager",
    "RefreshSession",
    "RateLimiter",
    "RateLimitResult",
    "RateLimitStore",
    "RevocationStore",
    "InMemoryRateLimitStore",
    "require_auth",
    "validate_creds_structure",
    "PasswordPolicy",
    "UsernamePolicy",
    "validate_password",
    "validate_username",
    "extract_bearer_token",
    "generate_otp",
    "hash_otp",
    "record_failed_attempt",
    "verify_otp",
    "OtpRecord",
    "TokenHandler",
    "SessionManager",
]
