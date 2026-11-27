# Looma Auth — API Reference & Operations Guide

## 1. OpenID Connect & OAuth 2.0 Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/.well-known/openid-configuration` | OpenID Connect Discovery metadata document |
| `GET` | `/.well-known/jwks.json` | Public RS256 JSON Web Key Set (never exposes private keys) |
| `GET` | `/oauth/authorize` | Authorization Code + PKCE (`S256`) consent check / UI redirect |
| `POST` | `/api/v1/oauth/authorize/decision` | Authenticated user consent approval or denial (issues single-use code) |
| `POST` | `/oauth/token` | Token exchange (`authorization_code` with PKCE, `refresh_token` with rotation & reuse detection) |
| `POST` | `/oauth/revoke` | RFC 7009 token revocation (access tokens and refresh token families) |
| `GET` | `/oauth/userinfo` | OIDC UserInfo endpoint authenticated via `Authorization: Bearer <access_token>` |

## 2. Authentication & Identity Endpoints (`/api/v1/auth/*`)

- `POST /api/v1/auth/register` — Register identity with Argon2id password, unique username, email verification token, and permanent `looma_uid`.
- `POST /api/v1/auth/login` — Authenticate with email/username + password, brute-force lockout enforcement, suspicious login detection, and TOTP MFA challenge step.
- `POST /api/v1/auth/mfa/verify` — Complete login using 6-digit TOTP code or single-use recovery code.
- `POST /api/v1/auth/logout` — Revoke current session and clear HttpOnly session cookie.
- `GET /api/v1/auth/me` — Return current authenticated identity, session metadata, CSRF token, and security summary.
- `POST /api/v1/auth/verify-email` — Confirm email verification token.
- `POST /api/v1/auth/forgot-password` — Issue time-limited recovery token via SMTP.
- `POST /api/v1/auth/reset-password` — Reset password using recovery token and revoke all existing sessions.
- `POST /api/v1/auth/passkeys/login/options` & `POST /api/v1/auth/passkeys/login/verify` — WebAuthn FIDO2 passwordless authentication.
- `GET /api/v1/bootstrap/status` & `POST /api/v1/bootstrap/admin` — One-time initial platform administrator setup (locks permanently once claimed).

## 3. Account & Security Center Endpoints (`/api/v1/account/*`)

- `PATCH /api/v1/account/personal` — Update first name, last name, date of birth, business context.
- `PATCH /api/v1/account/profile` — Update username (preserving history in `usernames`), display name, bio, avatar.
- `GET/POST/DELETE /api/v1/account/emails` & `POST /api/v1/account/emails/:id/primary` — Manage multiple email addresses.
- `POST /api/v1/account/password` — Change password with current password check + Argon2id re-hashing.
- `POST /api/v1/account/mfa/totp/setup`, `POST /api/v1/account/mfa/totp/confirm`, `DELETE /api/v1/account/mfa/totp` — Enroll/disable TOTP MFA.
- `POST /api/v1/account/recovery-codes/regenerate` — Generate 10 single-use recovery codes (stored hashed).
- `GET/POST/DELETE /api/v1/account/recovery-methods` — Manage backup email/phone recovery methods (encrypted at rest).
- `POST /api/v1/account/passkeys/register/options`, `POST /api/v1/account/passkeys/register/verify`, `DELETE /api/v1/account/passkeys/:id` — Manage WebAuthn Passkeys.
- `GET /api/v1/account/sessions`, `DELETE /api/v1/account/sessions/:id`, `POST /api/v1/account/sessions/revoke-others` — Active sessions & devices.
- `GET /api/v1/account/applications`, `DELETE /api/v1/account/applications/:clientId` — Connected OAuth apps & consent revocation.
- `GET /api/v1/account/activity` — Login history, suspicious alerts, security events.
- `GET /api/v1/account/export` — Export personal account JSON archive.
- `POST /api/v1/account/delete` — Password-verified account deletion and full session/token revocation.

## 4. Developer Platform Endpoints (`/api/v1/developer/*`)

- `GET /api/v1/developer/clients` — List ecosystem & developer-owned OAuth clients.
- `POST /api/v1/developer/clients` — Register new OAuth client (`third_party` starts as `pending_review` unless approved by admin).
- `PATCH /api/v1/developer/clients/:id` — Update redirect URIs, allowed scopes, homepage, and metadata.
- `POST /api/v1/developer/clients/:id/rotate-secret` — Rotate client secret (returns plaintext once; stores hash).
- `POST /api/v1/developer/clients/:id/revoke` — Revoke all issued tokens & grants for a client.
- `GET /api/v1/developer/clients/:id/events` — Inspect authentication & authorization events for a client.

## 5. Administration Console Endpoints (`/api/v1/admin/*`, RBAC: `super_admin` / `security_admin`)

- `GET /api/v1/admin/overview` — Platform identity metrics.
- `GET /api/v1/admin/users`, `GET /api/v1/admin/users/:id`, `POST /api/v1/admin/users/:id/suspend`, `POST /api/v1/admin/users/:id/restore`, `POST /api/v1/admin/users/:id/revoke-sessions` — Account governance (passwords and hashes are NEVER queried or returned).
- `GET /api/v1/admin/security-events` — Platform-wide security event investigation.
- `GET /api/v1/admin/clients`, `POST /api/v1/admin/clients/:id/status` — Approve, suspend, or revoke registered OAuth apps.
- `GET /api/v1/admin/grants`, `DELETE /api/v1/admin/grants/:id` — Review and revoke user-to-app grants.
- `GET/PATCH /api/v1/admin/policies` — Configure lockout thresholds, token lifetimes, password policy, MFA enforcement.
- `GET /api/v1/admin/audit-logs` — Inspect tamper-evident hash-chained immutable administrative audit logs.
- `POST /api/v1/admin/signing-keys/rotate` — Rotate active RS256 OIDC signing key while retaining retiring keys in JWKS for seamless validation.
- `POST /api/v1/admin/migration/import` — Import legacy Firebase user records preserving UIDs.

## 6. Operations, Secret Rotation & Backups

- **Automated Migrations**: Run automatically on server startup via `server/db/migrate.ts`, or manually via `npm run migrate`.
- **Key Rotation**: RS256 JWK keys are stored encrypted in `signing_keys`. Rotating creates a new active keypair (`kid`) and transitions the prior key to `retiring` so existing JWTs remain valid until expiry before pruning.
- **Automated Backups**: Execute `npm run backup` (or cron `0 2 * * * pg_dump $DATABASE_URL | gzip > /backups/looma-auth-$(date +%F).sql.gz`). Restore via `gunzip -c backup.sql.gz | psql $DATABASE_URL`.
- **TLS Enforcement**: Terminate TLS 1.3 at the reverse proxy (Nginx/Caddy/Cloud Load Balancer) forwarding `X-Forwarded-Proto: https` and enforce HSTS headers via `@fastify/helmet`.
