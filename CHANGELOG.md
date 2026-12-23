# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [3.0.1] - 2026-12-23

### Added
- Runnable FastAPI example with SQLite signup, login, refresh token rotation and a protected route.
- FastAPI example: rotation leeway window (`ROTATION_LEEWAY_SECONDS`, default 10). Replaying
  a just-rotated refresh token inside the window re-rotates the family's active row and
  returns a fresh pair instead of revoking the whole family, so concurrent double-submits
  no longer log the user out. Setting it to 0 restores strict revoke-on-every-replay.
- `verify_jwt(..., leeway=...)` clock-skew tolerance, forwarded to PyJWT's claim validation (#28).
- `record_failed_attempt(record)` OTP helper returning a new `OtpRecord` with the attempt
  counted, so callers can enforce the documented lockout recommendation (#27).
- `tests/test_docs_examples.py` now pins every README `python` fence verbatim and executes the
  pinned constants, so text drift between README.md and the suite fails CI (#30).

### Fixed
- `RateLimiter.check_limit()` now reports the remaining seconds until reset in both
  `RateLimitExceeded.retry_after` and the error message when the store provides a usable TTL (#26).
- Timezone-naive datetimes passed to `RefreshManager.rotate()` expiry, `verify_otp`, and
  `verify_password` rehash surfaces now raise typed errors instead of `TypeError` or silent
  mis-comparison (#21).
- `verify_password` distinguishes a wrong password from a corrupt stored hash (#22).
- `create_jwt` rejects unknown keyword arguments instead of ignoring them (#23).
- The `py.typed` marker now ships in the wheel and sdist, so PEP 561 type checkers see the
  annotations (#24).
- Corrected `jwt.py` docstrings: default algorithm, the `refresh_days` key, and the audience
  contract (#25).
- `InMemoryRateLimitStore` is now thread-safe via a lock, and the `RateLimitStore` protocol
  documents that backends should make the `incr`/`expire` pair atomic (#29).

## [3.0.0] - 2026-12-21

### Removed
- All deprecated pre-2.0 aliases kept working since 2.0.0 via `DeprecationWarning` (#16).
  Migrate each removed name to its 2.0.0 replacement:
  - `verifyPassword` -> `verify_password`
  - `resetPassword` -> `reset_password`
  - `jwtHandler` -> `JWTHandler`
  - `JWTHandler.createJwt` -> `JWTHandler.create_jwt`
  - `JWTHandler.verifyJwt` -> `JWTHandler.verify_jwt`
  - `require_auth(isBlacklisted=...)`, including the 1.x positional flag shim, ->
    `require_auth(is_revoked=...)` with a callable receiving the decoded payload
  - `RateLimiter.maxRequests` (read and write) -> `RateLimiter.max_requests`
  - The `Security` alias dict -> import `hash_password`, `verify_password`, `reset_password`,
    `needs_password_rehash`, and `verify_and_rehash` directly from `tokenly_auth`
- `tests/test_deprecations.py`, which existed solely to pin the removed aliases.

  Note: `TokenHandler` and `SessionManager` remain warning-free aliases of `JWTHandler` and
  `RefreshManager`; they were never deprecated and are not part of this removal.

## [2.0.0] - 2026-12-21

### Added
- Typed exception hierarchy rooted at `TokenlyError` (inherits `ValueError`, so existing
  `except ValueError` handlers keep working): `InvalidTokenError`, `ExpiredTokenError`,
  `RevokedTokenError`, `RateLimitExceeded` (carries `retry_after`), `InvalidCredentialsError`,
  `AccountLockedError`, `RefreshTokenReuseError`, `ExpiredOtpError`, and
  `InsufficientScopeError` (carries `required` / `missing` sets) (#3).
- JWT claims support: `create_jwt` accepts `issuer`, `audience`, `not_before`, `scopes`,
  `roles`, and `extra_claims` (with a reserved-claim collision guard); `verify_jwt` enforces
  `audience` / `issuer` natively via PyJWT plus `required_scopes`, `required_roles`, and an
  `is_revoked(payload)` callback that raises `RevokedTokenError` (#4).
- Refresh-token rotation: `RefreshSession` value object, `RefreshManager.new_session()`, and
  `RefreshManager.rotate()` with constant-time comparison, `family_id` preservation, expiry
  rejection, and theft detection via `RefreshTokenReuseError` (#5).
- `RateLimitResult` frozen dataclass (`allowed`, `limit`, `used`, `remaining`, `reset_after`,
  `key`) with a `headers()` helper rendering `X-RateLimit-*` and `Retry-After`, returned by the
  new non-raising `RateLimiter.check()` (#6). Note: `X-RateLimit-Reset` is emitted as
  seconds-until-reset (delta-seconds, matching `Retry-After`) as mandated by the issue spec,
  not the epoch timestamp the IETF rate-limit header draft uses; this is a deliberate
  spec-level decision.
- PEP 544 storage protocols `RateLimitStore` (`incr`, `expire`, optional `ttl`) and
  `RevocationStore` (`is_revoked`), plus `InMemoryRateLimitStore`, a reference in-memory store
  for tests and demos (not for production) (#12).
- `PasswordPolicy` / `UsernamePolicy` dataclasses with secure defaults and
  `validate_password` / `validate_username`, which evaluate every rule and raise one typed
  error listing all violations (#11).
- `extract_bearer_token(header)`: framework-neutral `Authorization: Bearer` parsing with typed
  errors (#13).
- OTP layer: `generate_otp`, `hash_otp` (returns `OtpRecord`), and constant-time `verify_otp`
  with distinct expired-vs-wrong errors; delivery and persistence stay with the caller (#14).
- `needs_password_rehash(stored_hash)` and `verify_and_rehash(password, stored_hash)` in
  `tokenly_auth/crypto/passwords.py`: hash-upgrade detection backed by
  `argon2.PasswordHasher.check_needs_rehash`. Both are exposed via the `Security` dict
  (`Security["needs_rehash"]` / `Security["verify_and_rehash"]`).
- `tests/test_deprecations.py`: pins every deprecated name to emit exactly one
  `DeprecationWarning` per call with the warning attributed to caller code (#8).
- `tests/test_rehash.py`: pytest suite covering current/weak/malformed hashes,
  verify-and-rehash paths, and `Security` alias wiring.
- Wheel smoke test in CI (installs the built wheel into a clean venv and imports it).
- `pytest-cov`, `ruff`, and local `build`/`twine` in a `dev` extra; coverage config with branch coverage.
- Executable README examples (`tests/test_docs_examples.py`) so documented snippets cannot rot.
- Test suites for the rate limiter, the credential validator, and the `require_auth` decorator.
- `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, issue forms, and a PR template.

### Changed
- Public API renamed to PEP 8 canonical names: `verify_password`, `reset_password`,
  `JWTHandler` with `create_jwt` / `verify_jwt`, `require_auth(..., is_revoked=...)`, and the
  `RateLimiter.max_requests` attribute are now the documented API (#8).
- `Security` dict gains `hash_password` / `verify_password` / `reset_password` keys (#8).
- `RateLimiter` is typed against the `RateLimitStore` protocol; any duck-typed store with
  `incr` / `expire` keeps working (#12).
- `TokenHandler` is now an alias of `JWTHandler` and `SessionManager` of `RefreshManager`;
  both remain warning-free (#8).
- `verify_otp` now enforces the attempt budget: `OtpRecord` gained an `attempts` field
  (default 0) that the caller increments and persists on each failed verification, and a
  record whose `attempts` has reached `max_attempts` raises `AccountLockedError` even for the
  correct code. The stored hash stays unsalted SHA-256 over the 10^6 code space by design;
  at six digits salting adds no real brute-force resistance, so the short TTL and the lockout
  are the mitigations (#14).
- CI matrix now covers Python 3.9–3.13 on Linux plus 3.12 on macOS, with pip caching, ruff, and coverage.
- Publishing moved to PyPI **Trusted Publishing** (OIDC) with a build/`twine check` stage and an
  artifact hand-off, replacing the token-based single-job upload. Releases now trigger on
  `published` rather than `created`, so drafts no longer publish early.
- README rewritten for the 2.0 API: canonical names, runnable snippets for every feature, and
  a deprecation-policy section replacing the old roadmap.
- `requires-python` raised to `>=3.9` (3.8 is end-of-life and was untested).
- Package metadata: more classifiers, keywords, and project URLs (docs, changelog, source).

### Deprecated
- `verifyPassword` and `resetPassword`; use `verify_password` / `reset_password` (#8).
- `jwtHandler` and its `createJwt` / `verifyJwt` methods; use `JWTHandler` with
  `create_jwt` / `verify_jwt` (#8).
- `require_auth(isBlacklisted=...)`; use the `is_revoked` callback (#8).
- `RateLimiter.maxRequests`; use `max_requests` (#8).
- `Security["verify"]` and `Security["reset"]`; use `Security["verify_password"]` /
  `Security["reset_password"]` (#8).
- All deprecated names keep working and emit exactly one `DeprecationWarning` per call.
  Removal is planned for a future major release.

### Removed
- `revlimiter` dependency: it was declared in an earlier release but never imported
  anywhere (#12).

### Fixed
- `RefreshSession.raw_token` is excluded from the dataclass `repr`, so incidental logging of a
  session object can no longer write the live refresh token to logs (#5).
- `require_auth(handler, True)` (the 1.x positional style) now routes the flag into the
  legacy `isBlacklisted` path with a `DeprecationWarning` instead of binding it to
  `is_revoked` and failing with a `TypeError` at request time; positional `False` behaves
  like the legacy default (#8).
- `RateLimiter.maxRequests` is writable again: assignment emits a `DeprecationWarning` and
  updates `max_requests` instead of raising `AttributeError` (#8).
- Tracked build artifacts (`dist/`, `tokenly_auth.egg-info/`) removed from the repository;
  `.gitignore` already covered them.
- Unused imports flagged by ruff in `crypto/passwords.py`, `tokens/refresh.py`, and `tests/test_security.py`.

## [1.1.4] — unreleased at tag time

### Added
- Password hash upgrade detection groundwork (`needs_password_rehash` / rehash-on-verify path).

### Fixed
- Session helpers return the raw refresh token instead of a pre-hashed value, matching the
  documented rotation flow (verify-then-hash-on-store).

## [1.1.3] — 2026-07-22
- Documentation and metadata fixes. **PyPI publish failed for this tag**, so it never shipped.

## [1.1.2] — 2026-07-22
- Restored the `tokenly-auth` distribution name after the `fastapi-auth` experiment.

## [1.1.1] — 2026-07-22
- Version bump accompanying the rename.

## [1.1.0] — 2026-07-22
- Renamed the distribution to `fastapi-auth` (reverted in 1.1.2).

## [1.0.0] — 2026-06-09
- Initial stable release: Argon2 password hashing, JWT creation/verification, refresh-token
  hashing, storage-agnostic rate limiting, `require_auth`, credential validation.

## [0.1.0] — 2026-06-08
- First public preview.
