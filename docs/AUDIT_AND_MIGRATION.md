# Looma Auth — Repository Audit & Existing Account Migration Strategy

## 1. Repository Audit (Pre-Implementation)

An audit of the initial `Looma-Auth` repository confirmed:
- **Existing Files**: `LICENSE` and `README.md` only.
- **Authentication Dependencies Found**: None (clean greenfield repository with zero Firebase Auth, Auth0, Clerk, Cognito, or third-party SDK dependencies).
- **Existing User Records in Repo**: None.

## 2. Architecture Overview

Looma Auth operates as a standalone, sovereign Identity Provider (IdP) and OAuth 2.0 / OpenID Connect Authorization Server:

- **Core Identity Engine**: Permanent immutable `looma_uid` (`lm_<24-char-base32>`), normalized `users`, `user_emails`, `usernames`, `credentials` (Argon2id), `passkeys` (WebAuthn FIDO2), `mfa_methods` (TOTP with AES-256-GCM encrypted secrets), `recovery_codes` (salted SHA-256 single-use codes), and `recovery_methods`.
- **OAuth 2.0 / OIDC Server**: Authorization Code Flow with mandatory PKCE (`S256`), OIDC Discovery (`/.well-known/openid-configuration`), asymmetric RS256 JWKS (`/.well-known/jwks.json`), short-lived JWT access tokens, signed ID tokens, rotating refresh tokens with family reuse detection, token revocation (`/oauth/revoke`), client registration, exact redirect URI validation, and consent tracking.
- **Ecosystem Separation**: Distinguishes personal identity (`sub` = `looma_uid`), optional business context (`business_name`, `account_type`), per-application grants (`application_grants`), and per-application scopes/memberships across Looma Social, Looma Messenger, Looma Ads, and Looma Commerce.
- **Storage & Infrastructure**: PostgreSQL (20 normalized tables + automated SQL migrations), Redis cache/rate-limit/challenge store (with in-process fallback for local standalone dev), and self-hosted SMTP via Nodemailer (with dev outbox inspection when SMTP is unconfigured).

## 3. Existing Firebase Account Migration Strategy

To migrate existing Looma accounts from legacy Firebase Authentication without deleting users, breaking active sessions, or losing user identifiers:

### Phase 1: Parallel Inventory & UID Preservation
1. Export existing Firebase Auth users via Firebase Admin SDK (`auth:export`) into an encrypted staging file.
2. Import records into Looma Auth using `POST /api/v1/admin/migration/import` (or `scripts/migrate-firebase.ts`).
3. Preserve each user's existing identifier in `users.legacy_firebase_uid` (indexed, unique) and optionally preserve canonical UIDs in `users.looma_uid` where compatible, ensuring downstream Looma apps (Social, Messenger, Ads, Commerce) maintain referential integrity.
4. Set imported accounts to `status = 'migration_pending'` (or `'active'` with `requires_password_migration = true`) without deleting or revoking legacy sessions.

### Phase 2: Seamless Dual-Mode Cutover
1. **Verified Credential Migration**: When a migrated user visits Looma Auth, if Firebase scrypt hash parameters are available in the import payload, Looma Auth verifies the password once and transparently re-hashes it into native Argon2id (`credentials.password_hash`).
2. **Secure Password Reset Fallback**: Where legacy accounts used external federated login or incompatible hashes, Looma Auth issues a verified one-time `firebase_migration` token in `account_recovery_requests` sent to their verified primary email so the user sets a native Looma password or registers a Passkey without losing account history.

### Phase 3: Rollout & Decommissioning
1. Switch Looma Social, Looma Messenger, Looma Ads, and Looma Commerce to validate Looma Auth RS256 JWTs via `/.well-known/jwks.json` alongside a dual-issuer verification window.
2. Monitor completion rates in the Admin Console Migration panel.
3. Retire legacy Firebase Auth tokens only after 100% of active sessions have rotated onto Looma Auth.
