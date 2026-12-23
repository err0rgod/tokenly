<img src="./assets/icon.svg" alt="Tokenly" width="48" height="48" />

# Tokenly Auth

**Database-agnostic authentication primitives for Python: Argon2id hashing, JWTs, refresh-token rotation, and rate limiting, with zero ORM opinions.**

[![Tests](https://github.com/err0rgod/tokenly/actions/workflows/tests.yml/badge.svg)](https://github.com/err0rgod/tokenly/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/tokenly-auth.svg)](https://pypi.org/project/tokenly-auth/)
[![Python versions](https://img.shields.io/pypi/pyversions/tokenly-auth.svg)](https://pypi.org/project/tokenly-auth/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-live-brightgreen.svg)](https://tokenly.nirbhay.me/)

---

## Why another auth library?

Most Python auth libraries want to own your database. They ship an ORM model, a migration, a
`User` table, and an opinion about your schema. If your users already live somewhere else (a
legacy Postgres, MongoDB, Redis, a multi-tenant setup, or an internal service) you end up
fighting the library instead of using it.

Tokenly takes the opposite approach: **it does the cryptography and gives you the result.** You
own the schema. You own the query. You decide where the hash is stored.

| | Tokenly Auth | Framework-coupled solutions |
|---|---|---|
| Database / ORM | **none, you choose** | SQLAlchemy, SQLModel, Django ORM |
| Framework | any (FastAPI, Flask, Django, Starlette, Litestar, bare WSGI) | usually one |
| What you get | hashing, JWTs, refresh rotation, rate limiting, validation | the above **plus** models and endpoints |
| Upgrade path | adopt it one primitive at a time | all-or-nothing |

It is a **toolkit, not a framework.** If you want a batteries-included `User` model with signup
endpoints, use `fastapi-users` or `django-allauth`. If you already have users stored somewhere
and need the security primitives to be correct, this is for you.

---

## Installation

```bash
pip install tokenly-auth
```

Requires Python 3.9+. Dependencies: `pyjwt` and `argon2-cffi`. Nothing else.

---

## Quick start

### 1. Password hashing (Argon2id)

```python
from tokenly_auth import hash_password, reset_password, verify_password

hashed = hash_password("my_secure_password")
is_valid = verify_password("my_secure_password", hashed)  # True
is_valid = verify_password("wrong_password", hashed)  # False

# Change password: verify the old one, hash the new one
new_hash = reset_password(hashed, "my_secure_password", "a_better_password")
```

Hashes are Argon2id (`$argon2id$...`) with library-default parameters. Store the returned string
in whatever column you like; it is self-describing, so future parameter upgrades never
invalidate existing hashes. `needs_password_rehash` and `verify_and_rehash` detect and upgrade
older hashes on login.

### 2. Access tokens with claims and revocation

```python
from tokenly_auth import JWTHandler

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
```

`create_jwt` also accepts `not_before`, `roles`, and `extra_claims` (custom claims, guarded so
they can never overwrite reserved claims). `iss` / `aud` / `nbf` are enforced natively by
PyJWT; missing scopes or roles raise `InsufficientScopeError`, a distinct error you can tell
apart from authentication failures.

Revocation is a callback over your own store, so it stays database-agnostic:

```python
from tokenly_auth import RevokedTokenError

revoked_jtis = {payload["jti"]}  # your Redis set, SQL table, ...

try:
    handler.verify_jwt(
        tokens["access_token"],
        audience="api://payments",
        is_revoked=lambda p: p["jti"] in revoked_jtis,
    )
except RevokedTokenError:
    ...  # 401: token was revoked
```

The refresh token comes back **raw** and must be hashed before storage:

```python
from tokenly_auth import RefreshManager

manager = RefreshManager()
stored = manager.hash_refresh_token(tokens["refresh_token"])  # sha256 hex, safe to persist
```

### 3. Typed exceptions

Everything the library raises inherits from `TokenlyError`, which itself inherits
`ValueError`, so existing `except ValueError` handlers keep working while new code can be
precise:

```python
from tokenly_auth import ExpiredTokenError, InvalidTokenError

try:
    payload = handler.verify_jwt(token)
except ExpiredTokenError:
    ...  # 401: ask the client to refresh
except InvalidTokenError:
    ...  # 401: reject the request
```

The hierarchy: `InvalidTokenError`, `ExpiredTokenError`, `RevokedTokenError`,
`RateLimitExceeded` (carries `retry_after`), `InvalidCredentialsError`, `AccountLockedError`,
`RefreshTokenReuseError`, `ExpiredOtpError`, and `InsufficientScopeError` (carries `required`
and `missing` sets).

### 4. Refresh-token rotation

`RefreshManager.new_session` / `rotate` implement rotate-on-every-use with reuse detection,
and do zero I/O: you persist `token_hash` (never `raw_token`), `jti`, `family_id`, and the
timestamps wherever you like.

```python
from tokenly_auth import RefreshManager, RefreshTokenReuseError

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
```

`RefreshTokenReuseError` is a direct `TokenlyError` subclass, so a generic
`except InvalidTokenError` does not swallow theft detection.

### 5. Rate limiting with real headers

```python
from tokenly_auth import InMemoryRateLimitStore, RateLimiter

limiter = RateLimiter(storage_client=InMemoryRateLimitStore(), max_requests=5, window=60)

result = limiter.check(identifier="203.0.113.7", action="login")
if not result.allowed:
    headers = result.headers()  # X-RateLimit-Limit / -Remaining / -Reset + Retry-After
    ...  # return 429 Too Many Requests with those headers
```

`check()` never raises; it returns a `RateLimitResult` (`allowed`, `limit`, `used`,
`remaining`, `reset_after`, `key`). If you prefer the raising style, `check_limit()` still
raises `RateLimitExceeded`. Its `retry_after` matches `reset_after` and reports the seconds
until reset. If the store provides no usable TTL, both use the configured window.

```python
from tokenly_auth import RateLimitExceeded

try:
    limiter.check_limit(identifier="203.0.113.7", action="login")
except RateLimitExceeded as exc:
    retry_after = exc.retry_after
```

### 6. Bring your own store

`RateLimiter` is typed against two PEP 544 protocols: `RateLimitStore` (`incr`, `expire`,
optional `ttl`) and `RevocationStore` (`is_revoked`). Implement them over whatever backend you
already run:

```python
class MyRateLimitStore:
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
```

`InMemoryRateLimitStore` ships as a reference implementation for tests and demos. It is
**not for production**: counters live in a single process, memory growth is unbounded, and
state is lost on restart.

### 7. Protecting a route

```python
from tokenly_auth import extract_bearer_token, require_auth


@require_auth(jwt_handler=handler, is_revoked=lambda p: p["jti"] in revoked_jtis)
def protected_route(payload):
    return f"Hello {payload['sub']}"


# tokenly is framework-neutral; your adapter extracts and passes the raw token:
token = extract_bearer_token("Bearer eyJhbGciOiJ9...")
protected_route(token)  # -> "Hello user_id_123"
```

`require_auth` takes the raw bearer token as the first argument and hands the decoded payload
to your function. Wiring it into FastAPI or Flask is a three-line adapter (see the docs).
`extract_bearer_token` matches the `Bearer` scheme case-insensitively, tolerates extra
whitespace, and raises `InvalidTokenError` on a missing header, wrong scheme, or empty token.

### 8. Credential validation

```python
from tokenly_auth import PasswordPolicy, UsernamePolicy, validate_password, validate_username

validate_password("Tr0ub4dor&3")  # default policy
validate_username("nirbhay", UsernamePolicy(allowed_chars="alnum_-"))

relaxed = PasswordPolicy(min_length=12, require_symbol=False)
validate_password("CorrectHorse1BatteryStaple", relaxed)
```

Every rule is evaluated and every violation collected into one `InvalidCredentialsError`.
Default policy: username 3–15 alphanumeric characters; password ≥ 8 chars with upper, lower,
digit, and symbol. The `validate_creds_structure` decorator keeps enforcing those exact
defaults for the decorator style:

```python
from tokenly_auth import validate_creds_structure


@validate_creds_structure
def signup(username: str, password: str): ...  # only reached if both pass the policy
```

### 9. One-time passwords

```python
from tokenly_auth import (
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
```

The stored hash is unsalted SHA-256 over a 10^6 code space by design: at six digits salting
buys no real brute-force resistance, so the mitigations are the short TTL and the
`max_attempts` lockout, both enforced by `verify_otp` as long as you persist `attempts`.
Always set a small `max_attempts` (for example 5, as above): the default `None` disables the
lockout entirely, and the 10^6 code space is brute-forceable within the TTL without it.

---

## Runnable examples

Try the [FastAPI app](examples/fastapi_app.py) from the repository root in a virtual environment.

```bash
python -m pip install -e . "tokenly-auth>=2.0.0" fastapi uvicorn
python examples/fastapi_app.py
```

Open [Swagger UI](http://127.0.0.1:8000/docs) and use **Try it out**.

1. Send `{"username": "alice", "password": "SecurePass1!"}` to `POST /signup`, then to `POST /login`.
2. Paste the access token into **Authorize** and call `GET /me`.
3. Send `{"refresh_token": "<token from login>"}` to `POST /refresh`. Save the new pair.
   Reusing an old refresh token within `ROTATION_LEEWAY_SECONDS` (default 10) of its rotation
   is treated as a benign race: the family stays alive and the response carries a freshly
   rotated pair. Past the window, reuse returns HTTP 401 and revokes all refresh tokens from
   that login. Other logins remain valid. Already issued access tokens remain valid until
   expiry or restart.

This local demo creates `db.sqlite3` in the working directory. Users and refresh sessions
persist across restarts. The signing key changes on restart, so existing access tokens stop working.

The leeway window exists so a client that accidentally double-submits a refresh (network
retry, double-tap, racing tabs) does not get its whole session revoked. Tune it via
`ROTATION_LEEWAY_SECONDS` at the top of the example; setting it to 0 restores strict
revoke-on-every-replay. The trade-off: a stolen old token also works inside the window,
so keep it short.

The demo keeps rotated hashes to detect replay. For long-running apps, periodically delete
whole families once their latest refresh token expires. Deleting individual old hashes
earlier would prevent replay detection for those tokens.

## Security model: what this library does *not* do

Being explicit is part of being trustworthy:

- It does **not** store anything. No database, no cache, no files.
- It does **not** manage sessions. Refresh rotation is a helper; the state machine is yours.
- It does **not** call your mailer, SMS gateway, or OAuth provider.
- It does **not** decide revocation. `jti` is exposed so *you* can blacklist it in Redis or SQL.

Every primitive is small and covered by tests. If you find a gap, see [SECURITY.md](SECURITY.md).

---

## Status & migration notes

`3.0.0` is the current release. 2.0.0 shipped:

- a typed exception hierarchy rooted at `TokenlyError`, still `ValueError`-compatible (#3)
- JWT claims (`iss` / `aud` / `nbf` / `scopes` / `roles` / custom claims) and an `is_revoked` callback (#4)
- refresh-token rotation with reuse detection (`new_session` / `rotate` / `RefreshSession`) (#5)
- `RateLimitResult` with `headers()` for `X-RateLimit-*` and `Retry-After` responses (#6)
- PEP 544 storage protocols (`RateLimitStore`, `RevocationStore`) plus `InMemoryRateLimitStore` (#12)
- configurable `PasswordPolicy` / `UsernamePolicy` validation (#11)
- framework-neutral `extract_bearer_token` (#13)
- an OTP layer (`generate_otp` / `hash_otp` / `verify_otp` / `OtpRecord`) (#14)
- PEP 8 canonical names across the public API (#8)

**Migrating from 2.x.** 3.0.0 removed the deprecated pre-2.0 aliases (#16). Rename any
remaining uses: `verifyPassword` -> `verify_password`, `resetPassword` -> `reset_password`,
`jwtHandler` -> `JWTHandler`, `createJwt` / `verifyJwt` -> `create_jwt` / `verify_jwt`,
`require_auth(isBlacklisted=...)` -> `require_auth(is_revoked=...)`, and
`RateLimiter.maxRequests` -> `RateLimiter.max_requests`. The `Security` dict is gone; import
`hash_password`, `verify_password`, `reset_password`, `needs_password_rehash`, and
`verify_and_rehash` directly from `tokenly_auth`. `TokenHandler` and `SessionManager` remain
warning-free aliases of `JWTHandler` and `RefreshManager`.

---

## Development

```bash
git clone https://github.com/err0rgod/tokenly
cd tokenly
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
ruff check .
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the PR flow, [CHANGELOG.md](CHANGELOG.md) for release
history, and the [documentation site](https://tokenly.nirbhay.me/) for guides.

## License

MIT © Nirbhay Katiyar ([@err0rgod](https://github.com/err0rgod))
