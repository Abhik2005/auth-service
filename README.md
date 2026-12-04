# Auth Service

Production-grade authentication service built with Node.js + Express. Argon2id password hashing, short-lived JWT access tokens, opaque rotating refresh tokens with reuse detection and a rotation grace window, per-device sessions, TOTP MFA with backup codes, breached-password screening, account lockout, and CSRF-protected cookie flows.

## Highlights

- **Argon2id** password hashing (configurable cost) with dummy-hash timing equalization for unknown accounts.
- **Access tokens** are JWTs (`HS256` by default, or asymmetric `RS256` / `ES256` / `EdDSA` with `/.well-known/jwks.json`) bound to a server-side session id (`sid`) and the user's `tokenVersion`, so logout, password changes, role changes, and MFA disabling revoke access immediately.
- **Refresh tokens** are opaque random values stored only as HMAC hashes (peppered separately from the JWT key). They are delivered only in an `httpOnly` cookie, never in the response body. Rotation on every use, a **grace window** so parallel tabs do not trip detection, and **reuse detection** that revokes the whole token family.
- **Revocation is family-wide.** Logout, password change/reset, MFA changes, reuse detection, and session-limit eviction mark every session in the family, so a previously rotated token can never be replayed through the grace window to resurrect a revoked session.
- **Absolute session lifetime.** A session is hard-capped by `SESSION_ABSOLUTE_TTL_DAYS` in addition to the sliding refresh TTL, so a stolen token cannot be refreshed forever.
- **Multi-device sessions** with a configurable cap (oldest evicted first), per-session listing/revocation, and an optional Redis-backed session cache keyed per session so revocation is an exact delete.
- **MFA**: TOTP (RFC 6238, verified against published test vectors) with secrets encrypted at rest using AES-256-GCM, 10 single-use backup codes (constant-time comparison), and a short-lived signed challenge token. The challenge is single-use (server-side `jti` binding), each TOTP time-step is claimed atomically so an observed code cannot be replayed, and backup codes are consumed atomically. Login and MFA failures use separate per-account throttles, so re-submitting the password form cannot reset the MFA brute-force budget. Enrollment requires the current password and revokes other sessions.
- **Breached-password screening** via the HIBP range API using k-anonymity (only a 5-char SHA-1 prefix leaves the process). Fails open outside production and closed in production.
- **CSRF protection** for cookie-based refresh using a double-submit token; a body token never bypasses the check while the refresh cookie is present.
- **Email verification, reset, and email-change** with single-use, hashed, expiring tokens delivered through an encrypted-at-rest MongoDB outbox with exponential-backoff retries (`EmailOutbox`). Verification is enforced when `REQUIRE_EMAIL_VERIFICATION` is on: registration issues no tokens until verified.
- **Federated OAuth2/OIDC & WebAuthn Passkeys**: PKCE (`S256`) + login-CSRF-protected OIDC/OAuth2 login (`OAUTH_PROVIDERS`) and FIDO2/WebAuthn passkey registration & passwordless authentication (`ES256`, `RS256`, `EdDSA`).
- **Anti-automation on every credential check.** Login and MFA failures use dedicated per-account throttles so re-submitting the password form cannot reset the MFA brute-force budget. Endpoints that re-verify the password or code while already signed in (change-password, account deletion, MFA setup/disable) run through a separate per-user re-authentication budget, so a stolen access token cannot be used to guess the account password, and guessing there cannot lock the victim out of logging in.
- **Anti-enumeration** on register, login, lockout, forgot-password, and resend-verification; login failures are throttled per account so a distributed attack cannot evade the lockout by rotating source addresses, with a separate per-IP HTTP limit.
- **Observability**: JSON request logs with correlation IDs and secret redaction, persistent security `AuditLog` events (TTL-indexed), bounded-cardinality Prometheus metrics at `/metrics` (token- or loopback-protected), and split liveness/health/readiness probes that do not disclose dependency detail publicly.
- **Ops**: config validated at boot (production rejects placeholder/low-entropy secrets, unknown or misspelt application variables, requires CORS, SMTP, and https when verification is on), graceful shutdown with non-zero exit on fatal errors, non-root Docker image, authenticated Compose stack, CI with dependency and container scanning.

## Requirements

- Node.js 20+
- MongoDB 7 (local or hosted)
- Redis (optional; shared rate limiting + session cache)

## Quick start

```bash
npm install
cp .env.example .env
# generate secrets:
node -e "console.log(require('crypto').randomBytes(48).toString('base64'))"   # JWT_SECRET
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"   # TOKEN_PEPPER
npm run dev
```

Server: `http://localhost:5000`. Liveness: `GET /api/health/live`. Health: `GET /api/health`. Metrics: `GET /metrics` (loopback or bearer token).

### Docker

```bash
JWT_SECRET=$(openssl rand -base64 48) \
TOKEN_PEPPER=$(openssl rand -base64 32) \
MONGO_USERNAME=auth MONGO_PASSWORD=$(openssl rand -hex 24) \
REDIS_PASSWORD=$(openssl rand -hex 24) \
METRICS_TOKEN=$(openssl rand -base64 24) \
CORS_ORIGINS=https://app.example APP_URL=https://auth.example \
SMTP_URL=smtp://user:pass@smtp.example.com:587 \
docker compose up --build
```

The Compose stack requires Mongo and Redis credentials (use URL-safe passwords such as `openssl rand -hex 24` since they are interpolated into connection URIs), a metrics token, and a real SMTP URL; it refuses to start without them. `TRUST_PROXY` defaults to `false` because port 5000 is published directly.

## Configuration

All variables are validated at startup; the process refuses to boot with an invalid or unsafe config. In production, placeholder or low-entropy secrets, an empty `CORS_ORIGINS`, and (when verification is enabled) a missing `SMTP_URL` or non-https `APP_URL` are rejected.

| Variable                                             | Default                                 | Description                                                                               |
| ---------------------------------------------------- | --------------------------------------- | ----------------------------------------------------------------------------------------- |
| `NODE_ENV`                                           | `development`                           | `development`, `test`, `production`                                                       |
| `PORT`                                               | `5000`                                  | HTTP port                                                                                 |
| `MONGODB_URI`                                        | —                                       | Required MongoDB connection string                                                        |
| `REDIS_URL`                                          | empty                                   | Optional; shared rate-limit store + session cache                                         |
| `REPLICA_COUNT`                                      | `1`                                     | Instances behind the balancer; `>1` requires `REDIS_URL`                                  |
| `JWT_SECRET`                                         | —                                       | Required, min 32 chars                                                                    |
| `JWT_ALGORITHM`                                      | `HS256`                                 | `HS256`, `RS256`, `ES256`, or `EdDSA`                                                     |
| `JWT_PRIVATE_KEY` / `JWT_PUBLIC_KEY`                 | empty                                   | PEM keypair (required when `JWT_ALGORITHM` is `RS256`, `ES256`, or `EdDSA`)               |
| `JWT_KEY_ID`                                         | `default`                               | `kid` header and JWKS entry id for asymmetric signing                                     |
| `JWT_ADDITIONAL_PUBLIC_KEYS`                         | empty                                   | JSON array of `{ kid, publicKey, alg? }` for zero-downtime key rotation                   |
| `JWT_ACCESS_TTL`                                     | `15m`                                   | Access token lifetime                                                                     |
| `JWT_REFRESH_TTL_DAYS`                               | `7`                                     | Sliding refresh token/session lifetime                                                    |
| `SESSION_ABSOLUTE_TTL_DAYS`                          | `30`                                    | Hard cap on total session lifetime                                                        |
| `JWT_ISSUER` / `JWT_AUDIENCE`                        | `auth-service` / `auth-service-clients` | JWT claim checks                                                                          |
| `JWT_MFA_TTL`                                        | `5m`                                    | MFA challenge token lifetime                                                              |
| `TOKEN_PEPPER`                                       | —                                       | Required, min 16 chars; separate secret for refresh/reset/backup hashing                  |
| `MFA_ENCRYPTION_KEY`                                 | empty                                   | Optional 32+ char key for AES-256-GCM TOTP secrets (defaults to HKDF over `TOKEN_PEPPER`) |
| `CORS_ORIGINS`                                       | empty                                   | Comma-separated allow-list (required in production)                                       |
| `TRUST_PROXY`                                        | `false`                                 | Set `true` only behind a trusted reverse proxy                                            |
| `BODY_LIMIT`                                         | `100kb`                                 | Max JSON body size                                                                        |
| `APP_URL`                                            | `http://localhost:5000`                 | Base URL used in email links (https in production)                                        |
| `COOKIE_DOMAIN`                                      | empty                                   | Optional cookie domain                                                                    |
| `REQUIRE_EMAIL_VERIFICATION`                         | prod: `true`                            | Block login and token issuance until verified                                             |
| `RATE_LIMIT_ENABLED`                                 | `true`                                  | Toggle rate limiting                                                                      |
| `LOGIN_MAX_ATTEMPTS` / `LOGIN_LOCK_MINUTES`          | `5` / `15`                              | Per-account login/MFA lockout policy                                                      |
| `REAUTH_MAX_ATTEMPTS`                                | `5`                                     | Re-verification attempts for change-password and MFA setup/disable                        |
| `MAX_SESSIONS_PER_USER`                              | `10`                                    | Cap on active sessions; oldest evicted                                                    |
| `REFRESH_GRACE_SECONDS`                              | `10`                                    | Grace window for rotated tokens                                                           |
| `SESSION_CACHE_TTL_SECONDS`                          | `30`                                    | Session-lookup cache TTL (`0` disables)                                                   |
| `BREACH_CHECK_ENABLED`                               | prod/dev: `true`, test: `false`         | HIBP screening (fails closed in production)                                               |
| `ARGON2_MEMORY_COST` / `_TIME_COST` / `_PARALLELISM` | `19456` / `2` / `1`                     | Argon2id tuning                                                                           |
| `SMTP_URL`                                           | empty                                   | SMTP DSN; required in production when verification is on                                  |
| `MAIL_FROM`                                          | `Auth Service <no-reply@auth.local>`    | Sender                                                                                    |
| `EMAIL_VERIFICATION_TTL_HOURS`                       | `24`                                    | Verification link lifetime                                                                |
| `PASSWORD_RESET_TTL_MINUTES`                         | `60`                                    | Reset link lifetime                                                                       |
| `EMAIL_OUTBOX_MAX_ATTEMPTS`                          | `5`                                     | Max delivery attempts before moving an outbox job to `dead`                               |
| `EMAIL_OUTBOX_POLL_MS`                               | `5000`                                  | Background outbox worker poll interval (ms)                                               |
| `EMAIL_OUTBOX_TTL_DAYS`                              | `7`                                     | Retention days for outbox records                                                         |
| `OAUTH_PROVIDERS`                                    | empty                                   | JSON array of OAuth2/OIDC provider configurations                                         |
| `WEBAUTHN_RP_ID` / `WEBAUTHN_RP_NAME`                | `APP_URL` host / `Auth Service`         | Relying Party identifier and display name for passkeys                                    |
| `WEBAUTHN_ORIGINS`                                   | `CORS_ORIGINS` + `APP_URL`              | Comma-separated allowed WebAuthn client origins                                           |
| `METRICS_ENABLED`                                    | `true`                                  | Expose `/metrics`                                                                         |
| `METRICS_TOKEN`                                      | empty                                   | Bearer token for `/metrics`; loopback-only when empty                                     |
| `LOG_REQUESTS`                                       | `true`                                  | Per-request structured logging                                                            |
| `AUDIT_LOG_TTL_DAYS`                                 | `90`                                    | Retention days for persisted security audit logs                                          |

## API

Full OpenAPI 3.1 specification: [openapi.yaml](openapi.yaml).

Base path: `/api/auth`. Success responses are `{ "data": ... }`; errors are `{ "error": { "code", "message", "requestId", "details?" } }`.

| Method | Endpoint                           | Auth           | Description                                                                        |
| ------ | ---------------------------------- | -------------- | ---------------------------------------------------------------------------------- |
| POST   | `/register`                        | —              | Create account; returns an access token and refresh cookie, or a verification flag |
| POST   | `/login`                           | —              | Authenticate; returns an access token and refresh cookie, or an `mfaToken`         |
| POST   | `/login/mfa`                       | —              | Complete MFA challenge with TOTP or backup code (single-use challenge)             |
| POST   | `/refresh`                         | refresh cookie | Rotate refresh token, issue new access token                                       |
| POST   | `/logout`                          | refresh cookie | Revoke current session (`allDevices: true` revokes all)                            |
| GET    | `/me`                              | Bearer         | Current user                                                                       |
| DELETE | `/me`                              | Bearer         | Delete current account (requires password) and revoke all sessions                 |
| POST   | `/change-password`                 | Bearer         | Change password, revoke all sessions                                               |
| POST   | `/change-email`                    | Bearer         | Request email change (password-verified; sends link to new address)                |
| POST   | `/confirm-email-change`            | —              | Confirm new email with token, bump `tokenVersion`, revoke all sessions             |
| GET    | `/audit-logs`                      | Bearer         | Paginated security audit events for the current user                               |
| GET    | `/sessions`                        | Bearer         | List active sessions                                                               |
| DELETE | `/sessions/:id`                    | Bearer         | Revoke one session                                                                 |
| POST   | `/verify-email`                    | —              | Consume verification token                                                         |
| POST   | `/resend-verification`             | —              | Resend verification link (always 202)                                              |
| POST   | `/forgot-password`                 | —              | Request reset link (always 202)                                                    |
| POST   | `/reset-password`                  | —              | Consume reset token, revoke sessions                                               |
| POST   | `/mfa/setup`                       | Bearer         | Start TOTP enrollment (requires current password; returns secret + otpauth URL)    |
| POST   | `/mfa/confirm`                     | Bearer         | Confirm enrollment, returns backup codes, revokes other sessions                   |
| POST   | `/mfa/disable`                     | Bearer         | Disable MFA (password + code), bump `tokenVersion`, revoke all sessions            |
| GET    | `/admin/users`                     | Bearer (admin) | Paginated user listing with optional `role` and `email` prefix filters             |
| PATCH  | `/admin/users/:id/role`            | Bearer (admin) | Update another user's role (`user`/`admin`) and revoke their sessions              |
| PATCH  | `/admin/users/:id/status`          | Bearer (admin) | Suspend or re-enable another user (`disabled`, `reason?`) and revoke sessions      |
| POST   | `/admin/users/:id/revoke-sessions` | Bearer (admin) | Revoke all active sessions and bump `tokenVersion` for a user                      |
| GET    | `/admin/audit-logs`                | Bearer (admin) | Paginated security audit log query across users (`userId`, `event`)                |
| GET    | `/oauth/providers`                 | —              | List configured OAuth2/OIDC provider IDs                                           |
| GET    | `/oauth/:provider/start`           | —              | Start OAuth2/OIDC PKCE authorization flow (JSON or `?redirect=true`)               |
| POST   | `/oauth/:provider/callback`        | OAuth cookie   | Complete OAuth2/OIDC callback and issue session tokens                             |
| POST   | `/webauthn/register/options`       | Bearer         | Generate passkey registration challenge and options                                |
| POST   | `/webauthn/register/verify`        | Bearer         | Verify attestation and register passkey                                            |
| POST   | `/webauthn/login/options`          | —              | Generate passkey login challenge                                                   |
| POST   | `/webauthn/login/verify`           | —              | Verify WebAuthn assertion and issue session tokens                                 |
| GET    | `/webauthn/credentials`            | Bearer         | List registered passkeys for current user                                          |
| DELETE | `/webauthn/credentials/:id`        | Bearer         | Remove a registered passkey                                                        |

Public asymmetric keys (when `JWT_ALGORITHM` is `RS256`, `ES256`, or `EdDSA`) are served at `GET /.well-known/jwks.json`.

Refresh tokens are delivered only as an `httpOnly`, `SameSite` cookie scoped to `/api/auth`, alongside a readable `csrf_token` cookie. Send the CSRF cookie value back as `X-CSRF-Token` on cookie-based refreshes and logouts. Body-supplied refresh tokens are supported for non-browser clients only when the refresh cookie is absent. Token-bearing responses are sent with `Cache-Control: no-store`.

### Example

```bash
curl -s -X POST http://localhost:5000/api/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"user@example.com","password":"Str0ng-Passw0rd!"}'

curl -s http://localhost:5000/api/auth/me \
  -H "Authorization: Bearer <accessToken>"
```

Status codes: `201` register, `200` login/refresh, `204` logout, `400` validation/breached password, `401` bad credentials or expired token, `403` forbidden / unverified email / CSRF failure, `409` email unavailable, `413` body too large, `429` rate limited / account locked.

## Architecture

```
src/
  app.js                  Express app factory (no side effects)
  server.js               Bootstrap, graceful shutdown, signal handling
  config/                 Env validation, logger, metrics, Mongo, Redis
  controllers/            Thin HTTP layer
  services/               Auth logic, sessions, session cache, login throttle, mailer, breach check
  models/                 User + Session (TTL-indexed)
  middleware/             Auth, CSRF, metrics guard, validation, rate limits, request context, errors
  utils/                  Tokens, cookies, crypto, password, TOTP, Joi schemas
tests/                    Jest + Supertest integration and unit tests
```

Key design notes:

- Every protected route verifies `sid` against `Session` (or its cache entry) and checks the token's `tv` claim against the user's `tokenVersion`.
- `Session` has TTL indexes on `expiresAt` and `absoluteExpiresAt`, so expired sessions are cleaned automatically.
- Refresh reuse detection: a rotated token replayed after the grace window revokes every session in that family. A rotated token may be replayed through the grace window **at most once** (atomic claim), and explicit revocations mark the whole family so grace replay cannot resurrect a revoked session.
- Password changes, password resets, role changes, and MFA disabling bump `tokenVersion` and revoke all sessions; MFA enrollment revokes all other sessions while keeping the current session active.

## Security model

- Passwords: Argon2id, 12–128 chars with upper/lower/digit/symbol, breached-password rejection.
- Access tokens: `HS256` (default) or `RS256`/`ES256`/`EdDSA` JWT, 15 min, `iss`/`aud`/`sub`/`sid`/`jti`/`tv` claims verified; asymmetric public keys published at `/.well-known/jwks.json`.
- Refresh tokens: 48 random bytes, HMAC-SHA256 with a dedicated pepper, rotation + grace + reuse detection, cookie-only delivery.
- Session tokens never store plaintext secrets at rest.
- CSRF double-submit for cookie flows; a body token cannot bypass the check while the cookie is present. Cookies are `httpOnly` + `SameSite` + `Secure` in production.
- Rate limits: global API, auth endpoints, login (successful requests exempt), and password-reset throttles; Redis-backed when configured. Keys use normalized client addresses (IPv6 /56).
- Account lockout after repeated failed logins or MFA attempts, keyed per account so rotating source addresses does not reset the counter.
- Email verification and reset tokens are single-use, hashed, and expiring.
- `/metrics` requires a bearer token or a loopback caller; metric labels are bounded.

## Development

```bash
npm run dev              # watch mode
npm test                 # integration + unit tests (in-memory MongoDB)
npm run test:coverage    # coverage with enforced thresholds
npm run lint             # ESLint
npm run format           # Prettier
npm run check            # lint + format check + tests
```

## Known trade-offs

- The breach check fails closed in production: if HIBP is unreachable, registration and password reset reject the password until connectivity returns.
- Roles are minimal (`user`/`admin`); extend `requireRole` for finer-grained access.
- Email delivery is persisted through an encrypted MongoDB outbox (`EmailOutbox`) with exponential-backoff retries; exhausted jobs are marked `dead` and logged without recipient addresses.
- Without `REDIS_URL`, rate limiting, the session cache and the lockout counters are per-process; cross-instance revocation relies on the database read. Running more than one instance therefore requires `REDIS_URL` (enforced at startup via `REPLICA_COUNT`), otherwise each replica would grant its own attempt budget.
