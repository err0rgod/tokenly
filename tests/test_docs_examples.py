"""README code snippets, pinned verbatim and executed.

Two layers keep the docs honest:

1. Drift guard: every ```python fence in README.md is extracted at test time
   and compared, in order, against the string constants below. Editing a fence
   without updating the constant here (or vice versa) fails with a diff naming
   the drifted fence. ```bash fences are ignored.
2. Executable coverage: each behavior test executes the constants via ``exec``
   instead of re-typing the code, so the tested code can never diverge from
   the documented text.

Namespace chaining: several fences build on names from earlier ones. The JWT
fence (section 2) defines ``handler`` / ``tokens`` / ``payload``; the
revocation, refresh-hashing, typed-exceptions, and require-auth fences reuse
them. The RateLimitExceeded fence reuses ``limiter`` from the rate-limiting
fence, and the bring-your-own-store fence reuses the ``RateLimiter`` import.
``_namespace`` executes the constants in README order inside one shared dict,
mirroring a reader following the page top to bottom.

Two fences need help beyond chaining: the typed-exceptions fence references a
``token`` the page never binds (safe in the docs only because it sits inside
try/except), so the test supplies that binding; and the require-auth fence
ends by verifying the placeholder string ``"Bearer eyJhbGciOiJ9..."``, which
is not a real JWT, so it is executed expecting InvalidTokenError.
"""

import difflib
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tokenly_auth import (
    AccountLockedError,
    ExpiredOtpError,
    ExpiredTokenError,
    InvalidCredentialsError,
    InvalidTokenError,
    OtpRecord,
    RateLimitExceeded,
    RefreshTokenReuseError,
    RevokedTokenError,
    extract_bearer_token,
    record_failed_attempt,
    verify_otp,
    verify_password,
)

README_PATH = Path(__file__).resolve().parents[1] / "README.md"

# --- Verbatim copies of every ```python fence in README.md, in order --------

PASSWORD_HASHING = """from tokenly_auth import hash_password, reset_password, verify_password

hashed = hash_password("my_secure_password")
is_valid = verify_password("my_secure_password", hashed)  # True
is_valid = verify_password("wrong_password", hashed)  # False

# Change password: verify the old one, hash the new one
new_hash = reset_password(hashed, "my_secure_password", "a_better_password")
"""

JWT_CLAIMS = """from tokenly_auth import JWTHandler

handler = JWTHandler(SECRET_KEY="a-long-random-secret-at-least-32-bytes")

tokens = handler.create_jwt(
    sub="user_id_123",
    issuer="https://auth.example.com",
    audience="api://payments",
    scopes=["read:payments"],
)
# {
#   "access_token":  "<signed JWT>",
#   "refresh_token": "<raw, high-entropy token>",
#   "refresh_days":  7,
# }

payload = handler.verify_jwt(
    tokens["access_token"],
    audience="api://payments",
    issuer="https://auth.example.com",
    required_scopes=["read:payments"],
)
payload["sub"]  # "user_id_123"
payload["jti"]  # unique token id, store this if you need revocation
"""

REVOCATION_CALLBACK = """from tokenly_auth import RevokedTokenError

revoked_jtis = {payload["jti"]}  # your Redis set, SQL table, ...

try:
    handler.verify_jwt(
        tokens["access_token"],
        audience="api://payments",
        is_revoked=lambda p: p["jti"] in revoked_jtis,
    )
except RevokedTokenError:
    ...  # 401: token was revoked
"""

REFRESH_TOKEN_HASHING = """from tokenly_auth import RefreshManager

manager = RefreshManager()
stored = manager.hash_refresh_token(tokens["refresh_token"])  # sha256 hex, safe to persist
"""

TYPED_EXCEPTIONS = """from tokenly_auth import ExpiredTokenError, InvalidTokenError

try:
    payload = handler.verify_jwt(token)
except ExpiredTokenError:
    ...  # 401: ask the client to refresh
except InvalidTokenError:
    ...  # 401: reject the request
"""

REFRESH_ROTATION = """from tokenly_auth import RefreshManager, RefreshTokenReuseError

manager = RefreshManager()
session = manager.new_session(sub="user_id_123", days=7)
# Persist session.token_hash with jti + family_id; hand session.raw_token to
# the client exactly once.

# Every refresh rotates: old raw token in, new session out, same family.
rotated = manager.rotate(session, session.raw_token)
rotated.family_id == session.family_id  # True: same family, new token and jti

# Presenting a stale token afterwards means theft: revoke the whole family.
try:
    manager.rotate(rotated, session.raw_token)  # old token, new stored hash
except RefreshTokenReuseError:
    ...  # delete every stored session with this family_id
"""

RATE_LIMITING = """from tokenly_auth import InMemoryRateLimitStore, RateLimiter

limiter = RateLimiter(storage_client=InMemoryRateLimitStore(), max_requests=5, window=60)

result = limiter.check(identifier="203.0.113.7", action="login")
if not result.allowed:
    headers = result.headers()  # X-RateLimit-Limit / -Remaining / -Reset + Retry-After
    ...  # return 429 Too Many Requests with those headers
"""

RATE_LIMIT_EXCEEDED = """from tokenly_auth import RateLimitExceeded

try:
    limiter.check_limit(identifier="203.0.113.7", action="login")
except RateLimitExceeded as exc:
    retry_after = exc.retry_after
"""

BRING_YOUR_OWN_STORE = '''class MyRateLimitStore:
    """A RateLimitStore over your backend (Redis, Valkey, SQL, DynamoDB, ...)."""

    def __init__(self):
        self.counters = {}

    def incr(self, key: str) -> int:
        self.counters[key] = self.counters.get(key, 0) + 1
        return self.counters[key]

    def expire(self, key: str, seconds: int) -> None:
        # Schedule removal in your backend (Redis EXPIRE, a SQL job, ...).
        ...

    # Optional: ttl(key) -> int | None, used for accurate reset_after values.


limiter = RateLimiter(storage_client=MyRateLimitStore(), max_requests=5, window=60)
'''

PROTECTING_A_ROUTE = """from tokenly_auth import extract_bearer_token, require_auth


@require_auth(jwt_handler=handler, is_revoked=lambda p: p["jti"] in revoked_jtis)
def protected_route(payload):
    return f"Hello {payload['sub']}"


# tokenly is framework-neutral; your adapter extracts and passes the raw token:
token = extract_bearer_token("Bearer eyJhbGciOiJ9...")
protected_route(token)  # -> "Hello user_id_123"
"""

CREDENTIAL_VALIDATION = """from tokenly_auth import PasswordPolicy, UsernamePolicy, validate_password, validate_username

validate_password("Tr0ub4dor&3")  # default policy
validate_username("nirbhay", UsernamePolicy(allowed_chars="alnum_-"))

relaxed = PasswordPolicy(min_length=12, require_symbol=False)
validate_password("CorrectHorse1BatteryStaple", relaxed)
"""

VALIDATE_CREDS_STRUCTURE = """from tokenly_auth import validate_creds_structure


@validate_creds_structure
def signup(username: str, password: str): ...  # only reached if both pass the policy
"""

OTP_FLOW = """from tokenly_auth import (
    AccountLockedError,
    ExpiredOtpError,
    InvalidCredentialsError,
    generate_otp,
    hash_otp,
    record_failed_attempt,
    verify_otp,
)

code = generate_otp()  # e.g. "048231": six digits, leading zeros possible
record = hash_otp(code, ttl_seconds=300, max_attempts=5)

# Deliver `code` through your own email/SMS provider; tokenly never sends
# anything. Persist record.code_hash (never the raw code), record.expires_at,
# record.max_attempts, and record.attempts.

try:
    verify_otp(code, record)  # constant-time comparison
except AccountLockedError:
    # attempts reached max_attempts; even the correct code is now rejected.
    ...
except ExpiredOtpError:
    ...  # issue a new code
except InvalidCredentialsError:
    # Wrong code: count the attempt so verify_otp can enforce the lockout.
    record = record_failed_attempt(record)  # new record; persist it
"""

SNIPPETS = (
    PASSWORD_HASHING,
    JWT_CLAIMS,
    REVOCATION_CALLBACK,
    REFRESH_TOKEN_HASHING,
    TYPED_EXCEPTIONS,
    REFRESH_ROTATION,
    RATE_LIMITING,
    RATE_LIMIT_EXCEEDED,
    BRING_YOUR_OWN_STORE,
    PROTECTING_A_ROUTE,
    CREDENTIAL_VALIDATION,
    VALIDATE_CREDS_STRUCTURE,
    OTP_FLOW,
)

_FENCE_RE = re.compile(r"^```python\n(.*?)^```$", re.MULTILINE | re.DOTALL)


def _extract_readme_fences():
    """Return the bodies of every ```python fence in README.md, in order."""
    return _FENCE_RE.findall(README_PATH.read_text(encoding="utf-8"))


def _namespace(*snippets, bindings=None):
    """Execute snippets in README order in one shared namespace and return it.

    ``bindings`` pre-seeds the namespace, mirroring names a reader would have
    from earlier fences (or, for ``token``, from the surrounding prose).
    """
    namespace = {"pytest": pytest}
    if bindings:
        namespace.update(bindings)
    for snippet in snippets:
        exec(compile(snippet, "<readme>", "exec"), namespace)
    return namespace


def test_readme_fences_match_pinned_constants():
    """Any edit to a README ```python fence must be mirrored here, or fail."""
    extracted = _extract_readme_fences()
    assert len(extracted) == len(SNIPPETS), (
        f"README.md has {len(extracted)} ```python fences but "
        f"tests/test_docs_examples.py pins {len(SNIPPETS)} constants; "
        "add or remove a constant so every fence is pinned"
    )
    for index, (fence, pinned) in enumerate(zip(extracted, SNIPPETS)):
        if fence != pinned:
            diff = "\n".join(
                difflib.unified_diff(
                    pinned.splitlines(),
                    fence.splitlines(),
                    fromfile=f"tests/test_docs_examples.py constant #{index}",
                    tofile=f"README.md fence #{index}",
                    lineterm="",
                )
            )
            raise AssertionError(
                f"README.md ```python fence #{index} drifted from the pinned constant in "
                "tests/test_docs_examples.py. If the docs changed on purpose, update the "
                "constant to the new fence text; otherwise revert the README edit.\n" + diff
            )


def test_readme_password_hashing():
    ns = _namespace(PASSWORD_HASHING)
    hashed = ns["hashed"]
    assert hashed.startswith("$argon2")
    assert verify_password("my_secure_password", hashed) is True
    assert verify_password("wrong_password", hashed) is False
    assert verify_password("a_better_password", ns["new_hash"]) is True


def test_readme_access_tokens_with_claims_and_revocation():
    ns = _namespace(JWT_CLAIMS, REVOCATION_CALLBACK, REFRESH_TOKEN_HASHING)
    handler, tokens, payload = ns["handler"], ns["tokens"], ns["payload"]
    assert set(tokens) == {"access_token", "refresh_token", "refresh_days"}
    assert payload["sub"] == "user_id_123"
    assert "jti" in payload

    # The revocation fence caught RevokedTokenError; pin that behavior.
    with pytest.raises(RevokedTokenError):
        handler.verify_jwt(
            tokens["access_token"],
            audience="api://payments",
            is_revoked=lambda p: p["jti"] in ns["revoked_jtis"],
        )

    # The raw refresh token must be hashed before storage.
    stored = ns["stored"]
    assert len(stored) == 64
    assert stored == ns["manager"].hash_refresh_token(tokens["refresh_token"])


def test_readme_typed_exceptions():
    base = _namespace(JWT_CLAIMS)
    handler = base["handler"]
    expired = handler.create_jwt(sub="user_id_123", jwt_mins=-1)["access_token"]

    # The fence's except clauses only catch ExpiredTokenError/InvalidTokenError,
    # so a clean exec proves the raised error is one of those typed errors.
    _namespace(TYPED_EXCEPTIONS, bindings={**base, "token": expired})
    _namespace(TYPED_EXCEPTIONS, bindings={**base, "token": "not.a.jwt"})

    with pytest.raises(ExpiredTokenError):
        handler.verify_jwt(expired)
    with pytest.raises(InvalidTokenError):
        handler.verify_jwt("not.a.jwt")


def test_readme_refresh_rotation():
    ns = _namespace(REFRESH_ROTATION)
    manager, session, rotated = ns["manager"], ns["session"], ns["rotated"]
    assert rotated.family_id == session.family_id
    assert rotated.jti != session.jti
    assert rotated.raw_token != session.raw_token

    # The fence's stale-token attempt was caught; pin the theft signal.
    with pytest.raises(RefreshTokenReuseError):
        manager.rotate(rotated, session.raw_token)


def test_readme_rate_limiting(monkeypatch):
    now = 100.0
    monkeypatch.setattr("tokenly_auth.storage.time.monotonic", lambda: now)
    ns = _namespace(RATE_LIMITING)
    limiter = ns["limiter"]
    assert ns["result"].allowed is True

    for _ in range(4):  # the fence already spent the first of 5 requests
        assert limiter.check(identifier="203.0.113.7", action="login").allowed is True

    # Capacity is exhausted, so the raising-style fence records retry_after.
    # ttl() rounds remaining time up (int + 1), so at the exact window start
    # of a 60s window under a frozen clock it reports 61.
    ns = _namespace(RATE_LIMIT_EXCEEDED, bindings=ns)
    assert ns["retry_after"] == 61

    now += 55.5  # 4.5 seconds remain, rounded up to 5.
    result = limiter.check(identifier="203.0.113.7", action="login")
    assert result.allowed is False
    headers = result.headers()
    assert headers["X-RateLimit-Limit"] == "5"
    assert headers["X-RateLimit-Remaining"] == "0"
    assert headers["Retry-After"] == str(result.reset_after)

    # The raising style still works and carries retry_after.
    with pytest.raises(RateLimitExceeded) as exc_info:
        limiter.check_limit(identifier="203.0.113.7", action="login")
    assert exc_info.value.retry_after == result.reset_after == 5


def test_readme_bring_your_own_store():
    ns = _namespace(RATE_LIMITING, BRING_YOUR_OWN_STORE)
    limiter = ns["limiter"]  # rebound by the second fence to MyRateLimitStore
    assert limiter.check(identifier="203.0.113.7", action="login").allowed is True
    # Without a ttl() method the result falls back to the configured window.
    assert limiter.check(identifier="203.0.113.7", action="login").reset_after == 60


def test_readme_protecting_a_route():
    ns = _namespace(JWT_CLAIMS, REVOCATION_CALLBACK)
    # The fence's placeholder "Bearer eyJhbGciOiJ9..." is not a real JWT, so
    # executing it must fail with InvalidTokenError - after the decorator and
    # import lines have already populated the namespace.
    with pytest.raises(InvalidTokenError):
        exec(compile(PROTECTING_A_ROUTE, "<readme>", "exec"), ns)

    handler = ns["handler"]
    protected_route = ns["protected_route"]
    access_token = handler.create_jwt(sub="user_id_123")["access_token"]
    token = extract_bearer_token(f"Bearer {access_token}")
    assert protected_route(token) == "Hello user_id_123"

    # extract_bearer_token rejects a missing header, wrong scheme, or empty token.
    with pytest.raises(InvalidTokenError):
        extract_bearer_token(None)
    with pytest.raises(InvalidTokenError):
        extract_bearer_token("Basic dXNlcjpwYXNz")


def test_readme_credential_validation():
    ns = _namespace(CREDENTIAL_VALIDATION)
    with pytest.raises(InvalidCredentialsError):
        ns["validate_password"]("weak")

    ns = _namespace(VALIDATE_CREDS_STRUCTURE)
    signup = ns["signup"]
    # The documented body is `...`, so a passing call returns None; what
    # matters is that the decorator enforces the default policy.
    assert signup("nirbhay", "SecurePass1!") is None
    with pytest.raises(InvalidCredentialsError):
        signup("nirbhay", "weak")


def test_readme_otp_flow():
    ns = _namespace(OTP_FLOW)
    code, record = ns["code"], ns["record"]
    assert len(code) == 6
    assert code.isdigit()
    assert record.max_attempts == 5
    assert record.attempts == 0

    assert verify_otp(code, record) is True

    # A wrong code raises InvalidCredentialsError (never "000000" by construction).
    wrong_code = "000000" if code != "000000" else "111111"
    with pytest.raises(InvalidCredentialsError):
        verify_otp(wrong_code, record)
    # The caller counts the failed attempt so verify_otp can enforce the lockout.
    record = record_failed_attempt(record)
    assert record.attempts == 1

    # Once attempts reach max_attempts, even the correct code is rejected.
    locked = record
    while locked.attempts < locked.max_attempts:
        locked = record_failed_attempt(locked)
    with pytest.raises(AccountLockedError):
        verify_otp(code, locked)

    # An expired record raises ExpiredOtpError before the digest is checked.
    stale = OtpRecord(
        code_hash=record.code_hash,
        expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
    )
    with pytest.raises(ExpiredOtpError):
        verify_otp(code, stale)
