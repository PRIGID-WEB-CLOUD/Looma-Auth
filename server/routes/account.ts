import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import * as OTPAuth from 'otpauth';
import QRCode from 'qrcode';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  type AuthenticatorTransport,
} from '@simplewebauthn/server';
import type { AppConfig } from '../config.ts';
import type { DatabaseClient } from '../db/client.ts';
import type { EphemeralStore } from '../services/cache.ts';
import type { MailerService } from '../services/mailer.ts';
import {
  decryptSecret,
  encryptSecret,
  evaluatePasswordStrength,
  generateId,
  generateOpaqueToken,
  generateRecoveryCodes,
  hashOpaqueToken,
  hashPassword,
  maskEmail,
  maskPhone,
  normalizeRecoveryCode,
  verifyPassword,
} from '../services/crypto.ts';
import { getIdentityPolicies } from '../services/policies.ts';
import { recordSecurityEvent } from '../services/audit.ts';
import {
  clearSessionCookie,
  getClientIp,
  requireAuthenticatedSession,
} from '../services/sessions.ts';

export interface AccountRouteDeps {
  db: DatabaseClient;
  config: AppConfig;
  cache: EphemeralStore;
  mailer: MailerService;
}

const personalInfoSchema = z.object({
  firstName: z.string().trim().min(1).max(80),
  lastName: z.string().trim().min(1).max(80),
  dateOfBirth: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .optional()
    .nullable()
    .or(z.literal('')),
  accountType: z.enum(['personal', 'business']).optional(),
  businessName: z.string().trim().max(120).optional().nullable(),
});

const profileSchema = z.object({
  displayName: z.string().trim().min(1).max(120),
  username: z
    .string()
    .trim()
    .min(3)
    .max(32)
    .regex(/^[a-zA-Z0-9._-]+$/),
  bio: z.string().trim().max(320).optional(),
  avatarUrl: z
    .string()
    .trim()
    .max(500)
    .optional()
    .nullable()
    .refine(
      (val) => {
        if (!val) return true;
        if (val.startsWith('/src/assets/')) return true;
        try {
          const parsed = new URL(val);
          return parsed.protocol === 'https:';
        } catch {
          return false;
        }
      },
      { message: 'Avatar URL must be a safe HTTPS URL or built-in Looma asset.' }
    ),
});

function getRequestOrigin(request: { headers: Record<string, unknown>; protocol: string }, fallback: string): string {
  const host = (request.headers['x-forwarded-host'] || request.headers.host) as string | undefined;
  const proto = ((request.headers['x-forwarded-proto'] as string | undefined)?.split(',')[0]?.trim()) || request.protocol || 'http';
  if (!host) return fallback;
  return `${proto}://${host}`;
}

export async function registerAccountRoutes(
  app: FastifyInstance,
  deps: AccountRouteDeps
): Promise<void> {
  const { db, config, cache, mailer } = deps;

  // 1. Account Overview & Security Summary
  app.get('/api/v1/account/overview', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const [emails, sessions, grants, passkeys, mfa, recoveryCodes, recoveryMethods, alerts, cred] =
      await Promise.all([
        db.query<{ count: string; verified_count: string }>(
          `SELECT COUNT(*)::text AS count,
                  COUNT(*) FILTER (WHERE is_verified = TRUE)::text AS verified_count
           FROM user_emails WHERE user_id = $1`,
          [auth.user.id]
        ),
        db.query<{ count: string }>(
          `SELECT COUNT(*)::text AS count FROM sessions
           WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > NOW()`,
          [auth.user.id]
        ),
        db.query<{ count: string }>(
          `SELECT COUNT(*)::text AS count FROM application_grants
           WHERE user_id = $1 AND revoked_at IS NULL`,
          [auth.user.id]
        ),
        db.query<{ count: string }>(`SELECT COUNT(*)::text AS count FROM passkeys WHERE user_id = $1`, [
          auth.user.id,
        ]),
        db.query<{ count: string }>(
          `SELECT COUNT(*)::text AS count FROM mfa_methods WHERE user_id = $1 AND is_verified = TRUE`,
          [auth.user.id]
        ),
        db.query<{ count: string }>(
          `SELECT COUNT(*)::text AS count FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL`,
          [auth.user.id]
        ),
        db.query<{ count: string }>(
          `SELECT COUNT(*)::text AS count FROM recovery_methods WHERE user_id = $1`,
          [auth.user.id]
        ),
        db.query<{ count: string }>(
          `SELECT COUNT(*)::text AS count FROM security_events
           WHERE user_id = $1 AND is_suspicious = TRUE AND acknowledged_at IS NULL`,
          [auth.user.id]
        ),
        db.query<{ password_changed_at: string }>(
          `SELECT password_changed_at FROM credentials WHERE user_id = $1 LIMIT 1`,
          [auth.user.id]
        ),
      ]);

    return {
      user: auth.user,
      metrics: {
        totalEmails: Number(emails.rows[0]?.count || 0),
        verifiedEmails: Number(emails.rows[0]?.verified_count || 0),
        activeSessions: Number(sessions.rows[0]?.count || 0),
        connectedApps: Number(grants.rows[0]?.count || 0),
        passkeyCount: Number(passkeys.rows[0]?.count || 0),
        mfaEnabled: Number(mfa.rows[0]?.count || 0) > 0,
        remainingRecoveryCodes: Number(recoveryCodes.rows[0]?.count || 0),
        recoveryMethodCount: Number(recoveryMethods.rows[0]?.count || 0),
        unacknowledgedAlerts: Number(alerts.rows[0]?.count || 0),
        passwordChangedAt: cred.rows[0]?.password_changed_at || null,
      },
    };
  });

  // 2. Personal Information
  app.patch('/api/v1/account/personal', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const parsed = personalInfoSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        message: parsed.error.issues[0]?.message || 'Invalid personal information.',
      });
    }

    const accountType = parsed.data.accountType || auth.user.accountType;
    const businessName = accountType === 'business' ? parsed.data.businessName || null : null;

    await db.query(
      `UPDATE users
       SET first_name = $1, last_name = $2, date_of_birth = $3, account_type = $4, business_name = $5, updated_at = NOW()
       WHERE id = $6`,
      [
        parsed.data.firstName,
        parsed.data.lastName,
        parsed.data.dateOfBirth || null,
        accountType,
        businessName,
        auth.user.id,
      ]
    );

    await recordSecurityEvent(db, {
      userId: auth.user.id,
      eventType: 'personal_info_updated',
      severity: 'info',
      ipAddress: getClientIp(request),
      userAgent: request.headers['user-agent'] || 'Unknown',
    });

    return { updated: true };
  });

  // 3. Profile & Username Management
  app.patch('/api/v1/account/profile', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const parsed = profileSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        message: parsed.error.issues[0]?.message || 'Invalid profile update.',
      });
    }

    const nextNormUsername = parsed.data.username.toLowerCase();
    const currentNormUsername = auth.user.username.toLowerCase();

    if (nextNormUsername !== currentNormUsername) {
      const taken = await db.query<{ user_id: string }>(
        `SELECT user_id FROM usernames WHERE normalized_username = $1 LIMIT 1`,
        [nextNormUsername]
      );
      if (taken.rows.length > 0 && taken.rows[0].user_id !== auth.user.id) {
        return reply.code(409).send({
          error: 'username_taken',
          message: 'That username is already in use by another account.',
        });
      }
    }

    await db.withTransaction(async (tx) => {
      await tx.query(
        `UPDATE users SET display_name = $1, bio = $2, avatar_url = $3, updated_at = NOW() WHERE id = $4`,
        [parsed.data.displayName, parsed.data.bio ?? '', parsed.data.avatarUrl ?? null, auth.user.id]
      );

      if (nextNormUsername !== currentNormUsername) {
        await tx.query(
          `UPDATE usernames SET is_current = FALSE, released_at = NOW() WHERE user_id = $1 AND is_current = TRUE`,
          [auth.user.id]
        );
        const existingOwn = await tx.query<{ id: string }>(
          `SELECT id FROM usernames WHERE user_id = $1 AND normalized_username = $2 LIMIT 1`,
          [auth.user.id, nextNormUsername]
        );
        if (existingOwn.rows.length > 0) {
          await tx.query(
            `UPDATE usernames SET username = $1, is_current = TRUE, released_at = NULL WHERE id = $2`,
            [parsed.data.username, existingOwn.rows[0].id]
          );
        } else {
          await tx.query(
            `INSERT INTO usernames (id, user_id, username, normalized_username, is_current)
             VALUES ($1, $2, $3, $4, TRUE)`,
            [generateId('unm'), auth.user.id, parsed.data.username, nextNormUsername]
          );
        }
      }

      await recordSecurityEvent(tx, {
        userId: auth.user.id,
        eventType: 'profile_updated',
        severity: 'info',
        ipAddress: getClientIp(request),
        userAgent: request.headers['user-agent'] || 'Unknown',
        metadata: { usernameChanged: nextNormUsername !== currentNormUsername },
      });
    });

    return { updated: true };
  });

  app.get('/api/v1/account/usernames', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;
    const res = await db.query(
      `SELECT id, username, is_current, created_at, released_at
       FROM usernames WHERE user_id = $1 ORDER BY created_at DESC`,
      [auth.user.id]
    );
    return { usernames: res.rows };
  });

  // 4. Email Addresses Management
  app.get('/api/v1/account/emails', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;
    const res = await db.query(
      `SELECT id, email, is_primary, is_verified, verified_at, created_at
       FROM user_emails WHERE user_id = $1 ORDER BY is_primary DESC, created_at ASC`,
      [auth.user.id]
    );
    return { emails: res.rows };
  });

  app.post('/api/v1/account/emails', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;
    const body = (request.body || {}) as { email?: string };
    const emailParsed = z.string().trim().email().max(255).safeParse(body.email);
    if (!emailParsed.success) {
      return reply.code(400).send({ error: 'validation_error', message: 'Enter a valid email address.' });
    }

    const norm = emailParsed.data.toLowerCase();
    const exists = await db.query(`SELECT id FROM user_emails WHERE normalized_email = $1`, [norm]);
    if (exists.rows.length > 0) {
      return reply.code(409).send({ error: 'email_exists', message: 'This email address is already registered.' });
    }

    const emailId = generateId('eml');
    const rawToken = generateOpaqueToken(32);
    const tokenHash = hashOpaqueToken(rawToken, config.tokenPepper);
    const expiresAt = new Date(Date.now() + 24 * 3600 * 1000).toISOString();

    await db.query(
      `INSERT INTO user_emails
         (id, user_id, email, normalized_email, is_primary, is_verified, verification_token_hash, verification_expires_at)
       VALUES ($1, $2, $3, $4, FALSE, FALSE, $5, $6)`,
      [emailId, auth.user.id, emailParsed.data, norm, tokenHash, expiresAt]
    );

    const verifyUrl = `${getRequestOrigin(request, config.issuerUrl)}/verify-email?token=${encodeURIComponent(rawToken)}`;
    await mailer.send({
      to: emailParsed.data,
      subject: 'Verify your secondary Looma email address',
      template: 'email_verification',
      text: `Confirm this email address for your Looma account:\n${verifyUrl}`,
      actionUrl: verifyUrl,
    });

    await recordSecurityEvent(db, {
      userId: auth.user.id,
      eventType: 'email_added',
      severity: 'info',
      ipAddress: getClientIp(request),
      userAgent: request.headers['user-agent'] || 'Unknown',
      metadata: { email: emailParsed.data },
    });

    return reply.code(201).send({
      id: emailId,
      email: emailParsed.data,
      is_primary: false,
      is_verified: false,
      ...(config.isProduction ? {} : { devVerificationToken: rawToken }),
    });
  });

  app.post('/api/v1/account/emails/:id/resend', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;
    const { id } = request.params as { id: string };
    const res = await db.query<{ id: string; email: string; is_verified: boolean }>(
      `SELECT id, email, is_verified FROM user_emails WHERE id = $1 AND user_id = $2`,
      [id, auth.user.id]
    );
    const row = res.rows[0];
    if (!row) return reply.code(404).send({ error: 'not_found', message: 'Email address not found.' });
    if (row.is_verified) return reply.code(400).send({ error: 'already_verified', message: 'Email is already verified.' });

    const rawToken = generateOpaqueToken(32);
    const tokenHash = hashOpaqueToken(rawToken, config.tokenPepper);
    const expiresAt = new Date(Date.now() + 24 * 3600 * 1000).toISOString();

    await db.query(
      `UPDATE user_emails SET verification_token_hash = $1, verification_expires_at = $2 WHERE id = $3`,
      [tokenHash, expiresAt, row.id]
    );

    const verifyUrl = `${getRequestOrigin(request, config.issuerUrl)}/verify-email?token=${encodeURIComponent(rawToken)}`;
    await mailer.send({
      to: row.email,
      subject: 'Verify your Looma email address',
      template: 'email_verification',
      text: `Verify your Looma email address:\n${verifyUrl}`,
      actionUrl: verifyUrl,
    });

    return { sent: true, ...(config.isProduction ? {} : { devVerificationToken: rawToken }) };
  });

  app.post('/api/v1/account/emails/:id/primary', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;
    const { id } = request.params as { id: string };
    const res = await db.query<{ id: string; email: string; is_verified: boolean }>(
      `SELECT id, email, is_verified FROM user_emails WHERE id = $1 AND user_id = $2`,
      [id, auth.user.id]
    );
    const row = res.rows[0];
    if (!row) return reply.code(404).send({ error: 'not_found', message: 'Email not found.' });
    if (!row.is_verified) {
      return reply.code(400).send({
        error: 'verification_required',
        message: 'Verify this email address before making it primary.',
      });
    }

    await db.withTransaction(async (tx) => {
      await tx.query(`UPDATE user_emails SET is_primary = FALSE WHERE user_id = $1`, [auth.user.id]);
      await tx.query(`UPDATE user_emails SET is_primary = TRUE WHERE id = $1`, [row.id]);
      await tx.query(`UPDATE users SET email_verified = TRUE, updated_at = NOW() WHERE id = $1`, [auth.user.id]);
      await recordSecurityEvent(tx, {
        userId: auth.user.id,
        eventType: 'primary_email_changed',
        severity: 'warning',
        ipAddress: getClientIp(request),
        userAgent: request.headers['user-agent'] || 'Unknown',
        metadata: { email: row.email },
      });
    });

    return { updated: true };
  });

  app.delete('/api/v1/account/emails/:id', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;
    const { id } = request.params as { id: string };
    const res = await db.query<{ id: string; is_primary: boolean }>(
      `SELECT id, is_primary FROM user_emails WHERE id = $1 AND user_id = $2`,
      [id, auth.user.id]
    );
    const row = res.rows[0];
    if (!row) return reply.code(404).send({ error: 'not_found', message: 'Email not found.' });
    if (row.is_primary) {
      return reply.code(400).send({ error: 'cannot_delete_primary', message: 'Primary email cannot be removed.' });
    }
    await db.query(`DELETE FROM user_emails WHERE id = $1`, [row.id]);
    return { deleted: true };
  });

  // 5. Password Management
  app.post('/api/v1/account/password', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const body = (request.body || {}) as {
      currentPassword?: string;
      newPassword?: string;
      revokeOtherSessions?: boolean;
    };
    if (!body.currentPassword || !body.newPassword) {
      return reply.code(400).send({
        error: 'validation_error',
        message: 'Current password and new password are required.',
      });
    }

    const credRes = await db.query<{ password_hash: string }>(
      `SELECT password_hash FROM credentials WHERE user_id = $1 LIMIT 1`,
      [auth.user.id]
    );
    const currentHash = credRes.rows[0]?.password_hash;
    if (!currentHash || !(await verifyPassword(currentHash, body.currentPassword))) {
      return reply.code(401).send({
        error: 'invalid_current_password',
        message: 'Current password is incorrect.',
      });
    }

    const policies = await getIdentityPolicies(db);
    const strength = evaluatePasswordStrength(body.newPassword, policies.min_password_length);
    if (!strength.valid) {
      return reply.code(400).send({
        error: 'weak_password',
        message: strength.feedback[0] || 'New password does not meet security policy.',
        feedback: strength.feedback,
      });
    }

    const newHash = await hashPassword(body.newPassword);
    await db.withTransaction(async (tx) => {
      await tx.query(
        `UPDATE credentials SET password_hash = $1, password_changed_at = NOW(), updated_at = NOW() WHERE user_id = $2`,
        [newHash, auth.user.id]
      );
      if (body.revokeOtherSessions !== false) {
        await tx.query(
          `UPDATE sessions SET revoked_at = NOW() WHERE user_id = $1 AND id != $2 AND revoked_at IS NULL`,
          [auth.user.id, auth.sessionId]
        );
      }
      await recordSecurityEvent(tx, {
        userId: auth.user.id,
        eventType: 'password_changed',
        severity: 'high',
        ipAddress: getClientIp(request),
        userAgent: request.headers['user-agent'] || 'Unknown',
      });
    });

    return { updated: true };
  });

  // 6. Two-Step Verification (TOTP + Recovery Codes)
  app.get('/api/v1/account/mfa', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const [methods, codes] = await Promise.all([
      db.query(
        `SELECT id, type, label, is_verified, is_primary, created_at, last_used_at
         FROM mfa_methods WHERE user_id = $1 ORDER BY created_at DESC`,
        [auth.user.id]
      ),
      db.query<{ total: string; remaining: string }>(
        `SELECT COUNT(*)::text AS total, COUNT(*) FILTER (WHERE used_at IS NULL)::text AS remaining
         FROM recovery_codes WHERE user_id = $1`,
        [auth.user.id]
      ),
    ]);

    return {
      methods: methods.rows,
      recoveryCodes: {
        total: Number(codes.rows[0]?.total || 0),
        remaining: Number(codes.rows[0]?.remaining || 0),
      },
    };
  });

  app.post('/api/v1/account/mfa/totp/setup', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const body = (request.body || {}) as { label?: string };
    const label = (body.label || 'Authenticator App').trim().slice(0, 64);

    const secret = new OTPAuth.Secret({ size: 20 });
    const totp = new OTPAuth.TOTP({
      issuer: 'Looma Auth',
      label: auth.user.email || auth.user.username,
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
      secret,
    });

    const encrypted = encryptSecret(secret.base32, config.encryptionMasterKey, 'totp-secret');
    const methodId = generateId('mfa');

    // Remove any previous incomplete TOTP enrollment
    await db.query(
      `DELETE FROM mfa_methods WHERE user_id = $1 AND type = 'totp' AND is_verified = FALSE`,
      [auth.user.id]
    );
    await db.query(
      `INSERT INTO mfa_methods (id, user_id, type, label, secret_encrypted, is_verified, is_primary)
       VALUES ($1, $2, 'totp', $3, $4, FALSE, FALSE)`,
      [methodId, auth.user.id, label, encrypted]
    );

    const otpauthUri = totp.toString();
    const qrDataUrl = await QRCode.toDataURL(otpauthUri, { width: 220, margin: 1 });

    return reply.code(201).send({
      methodId,
      secret: secret.base32,
      otpauthUri,
      qrDataUrl,
    });
  });

  app.post('/api/v1/account/mfa/totp/confirm', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const body = (request.body || {}) as { methodId?: string; code?: string };
    if (!body.methodId || !body.code) {
      return reply.code(400).send({ error: 'validation_error', message: 'Verification code is required.' });
    }

    const res = await db.query<{ id: string; secret_encrypted: string }>(
      `SELECT id, secret_encrypted FROM mfa_methods WHERE id = $1 AND user_id = $2 AND type = 'totp'`,
      [body.methodId, auth.user.id]
    );
    const method = res.rows[0];
    if (!method) {
      return reply.code(404).send({ error: 'not_found', message: 'Pending authenticator setup not found.' });
    }

    const base32 = decryptSecret(method.secret_encrypted, config.encryptionMasterKey, 'totp-secret');
    const totp = new OTPAuth.TOTP({
      issuer: 'Looma Auth',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(base32),
    });
    const delta = totp.validate({ token: body.code.replace(/\s+/g, ''), window: 1 });
    if (delta === null) {
      return reply.code(400).send({
        error: 'invalid_totp_code',
        message: 'Code did not match. Verify your authenticator clock and try again.',
      });
    }

    const plainRecoveryCodes = generateRecoveryCodes(10);

    await db.withTransaction(async (tx) => {
      await tx.query(`DELETE FROM mfa_methods WHERE user_id = $1 AND type = 'totp' AND id != $2`, [
        auth.user.id,
        method.id,
      ]);
      await tx.query(
        `UPDATE mfa_methods SET is_verified = TRUE, is_primary = TRUE, last_used_at = NOW() WHERE id = $1`,
        [method.id]
      );
      await tx.query(`DELETE FROM recovery_codes WHERE user_id = $1`, [auth.user.id]);
      for (const code of plainRecoveryCodes) {
        const hashed = hashOpaqueToken(normalizeRecoveryCode(code), config.tokenPepper);
        await tx.query(
          `INSERT INTO recovery_codes (id, user_id, code_hash) VALUES ($1, $2, $3)`,
          [generateId('rcd'), auth.user.id, hashed]
        );
      }
      await tx.query(`UPDATE sessions SET mfa_verified = TRUE WHERE id = $1`, [auth.sessionId]);
      await recordSecurityEvent(tx, {
        userId: auth.user.id,
        eventType: 'mfa_totp_enrolled',
        severity: 'high',
        ipAddress: getClientIp(request),
        userAgent: request.headers['user-agent'] || 'Unknown',
      });
    });

    return { enabled: true, recoveryCodes: plainRecoveryCodes };
  });

  app.delete('/api/v1/account/mfa/totp', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const body = (request.body || {}) as { password?: string };
    const credRes = await db.query<{ password_hash: string }>(
      `SELECT password_hash FROM credentials WHERE user_id = $1 LIMIT 1`,
      [auth.user.id]
    );
    if (!body.password || !credRes.rows[0] || !(await verifyPassword(credRes.rows[0].password_hash, body.password))) {
      return reply.code(401).send({ error: 'invalid_password', message: 'Confirm your password to disable 2-Step Verification.' });
    }

    await db.withTransaction(async (tx) => {
      await tx.query(`DELETE FROM mfa_methods WHERE user_id = $1 AND type = 'totp'`, [auth.user.id]);
      await tx.query(`DELETE FROM recovery_codes WHERE user_id = $1`, [auth.user.id]);
      await recordSecurityEvent(tx, {
        userId: auth.user.id,
        eventType: 'mfa_totp_disabled',
        severity: 'high',
        ipAddress: getClientIp(request),
        userAgent: request.headers['user-agent'] || 'Unknown',
      });
    });

    return { disabled: true };
  });

  app.post('/api/v1/account/recovery-codes/regenerate', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const body = (request.body || {}) as { password?: string };
    const credRes = await db.query<{ password_hash: string }>(
      `SELECT password_hash FROM credentials WHERE user_id = $1 LIMIT 1`,
      [auth.user.id]
    );
    if (!body.password || !credRes.rows[0] || !(await verifyPassword(credRes.rows[0].password_hash, body.password))) {
      return reply.code(401).send({ error: 'invalid_password', message: 'Confirm your password to regenerate recovery codes.' });
    }

    const plainCodes = generateRecoveryCodes(10);
    await db.withTransaction(async (tx) => {
      await tx.query(`DELETE FROM recovery_codes WHERE user_id = $1`, [auth.user.id]);
      for (const code of plainCodes) {
        const hashed = hashOpaqueToken(normalizeRecoveryCode(code), config.tokenPepper);
        await tx.query(
          `INSERT INTO recovery_codes (id, user_id, code_hash) VALUES ($1, $2, $3)`,
          [generateId('rcd'), auth.user.id, hashed]
        );
      }
      await recordSecurityEvent(tx, {
        userId: auth.user.id,
        eventType: 'recovery_codes_regenerated',
        severity: 'warning',
        ipAddress: getClientIp(request),
        userAgent: request.headers['user-agent'] || 'Unknown',
      });
    });

    return { recoveryCodes: plainCodes };
  });

  // 7. Recovery Methods (Backup Email / Recovery Phone)
  app.get('/api/v1/account/recovery-methods', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;
    const res = await db.query(
      `SELECT id, type, masked_target, is_verified, verified_at, created_at
       FROM recovery_methods WHERE user_id = $1 ORDER BY created_at DESC`,
      [auth.user.id]
    );
    return { recoveryMethods: res.rows };
  });

  app.post('/api/v1/account/recovery-methods', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const schema = z.object({
      type: z.enum(['backup_email', 'recovery_phone']),
      target: z.string().trim().min(5).max(160),
    });
    const parsed = schema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'validation_error', message: 'Valid recovery target is required.' });
    }

    const { type, target } = parsed.data;
    if (type === 'backup_email' && !z.string().email().safeParse(target).success) {
      return reply.code(400).send({ error: 'validation_error', message: 'Enter a valid backup email address.' });
    }

    const encrypted = encryptSecret(target, config.encryptionMasterKey, 'recovery-method');
    const masked = type === 'backup_email' ? maskEmail(target) : maskPhone(target);
    const verificationCode = String(Math.floor(100000 + Math.random() * 900000));
    const codeHash = hashOpaqueToken(verificationCode, config.tokenPepper);
    const expiresAt = new Date(Date.now() + 15 * 60_000).toISOString();
    const id = generateId('rmth');

    await db.query(
      `INSERT INTO recovery_methods
         (id, user_id, type, target_encrypted, masked_target, is_verified, verification_code_hash, verification_expires_at)
       VALUES ($1, $2, $3, $4, $5, FALSE, $6, $7)`,
      [id, auth.user.id, type, encrypted, masked, codeHash, expiresAt]
    );

    if (type === 'backup_email') {
      await mailer.send({
        to: target,
        subject: 'Confirm your Looma backup recovery email',
        template: 'recovery_verification',
        text: `Your Looma Auth backup email verification code is: ${verificationCode}`,
      });
    }

    await recordSecurityEvent(db, {
      userId: auth.user.id,
      eventType: 'recovery_method_added',
      severity: 'info',
      ipAddress: getClientIp(request),
      userAgent: request.headers['user-agent'] || 'Unknown',
      metadata: { type, masked },
    });

    return reply.code(201).send({
      id,
      type,
      masked_target: masked,
      is_verified: false,
      ...(config.isProduction ? {} : { devVerificationCode: verificationCode }),
    });
  });

  app.post('/api/v1/account/recovery-methods/:id/verify', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;
    const { id } = request.params as { id: string };
    const body = (request.body || {}) as { code?: string };
    if (!body.code) {
      return reply.code(400).send({ error: 'validation_error', message: 'Verification code is required.' });
    }

    const codeHash = hashOpaqueToken(body.code.trim(), config.tokenPepper);
    const res = await db.query<{ id: string; verification_expires_at: string }>(
      `SELECT id, verification_expires_at FROM recovery_methods
       WHERE id = $1 AND user_id = $2 AND verification_code_hash = $3`,
      [id, auth.user.id, codeHash]
    );
    const row = res.rows[0];
    if (!row || new Date(row.verification_expires_at).getTime() <= Date.now()) {
      return reply.code(400).send({ error: 'invalid_code', message: 'Verification code is invalid or expired.' });
    }

    await db.query(
      `UPDATE recovery_methods
       SET is_verified = TRUE, verified_at = NOW(), verification_code_hash = NULL, verification_expires_at = NULL
       WHERE id = $1`,
      [row.id]
    );
    return { verified: true };
  });

  app.delete('/api/v1/account/recovery-methods/:id', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;
    const { id } = request.params as { id: string };
    await db.query(`DELETE FROM recovery_methods WHERE id = $1 AND user_id = $2`, [id, auth.user.id]);
    return { deleted: true };
  });

  // 8. Passkeys (WebAuthn FIDO2)
  app.get('/api/v1/account/passkeys', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;
    const res = await db.query(
      `SELECT id, credential_id, name, device_type, backed_up, transports, created_at, last_used_at
       FROM passkeys WHERE user_id = $1 ORDER BY created_at DESC`,
      [auth.user.id]
    );
    return { passkeys: res.rows };
  });

  app.post('/api/v1/account/passkeys/register/options', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const existing = await db.query<{ credential_id: string; transports: string[] }>(
      `SELECT credential_id, transports FROM passkeys WHERE user_id = $1`,
      [auth.user.id]
    );

    const rpID = (() => {
      try {
        return new URL(getRequestOrigin(request, config.issuerUrl)).hostname;
      } catch {
        return config.webauthnRpId;
      }
    })();

    const options = await generateRegistrationOptions({
      rpName: config.webauthnRpName,
      rpID,
      userName: auth.user.email || auth.user.username,
      userDisplayName: auth.user.displayName,
      userID: new TextEncoder().encode(auth.user.loomaUid),
      attestationType: 'none',
      excludeCredentials: existing.rows.map((row) => ({
        id: row.credential_id,
        transports: (Array.isArray(row.transports) ? row.transports : []) as AuthenticatorTransport[],
      })),
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'preferred',
      },
    });

    await cache.set(
      `webauthn_reg:${auth.user.id}`,
      JSON.stringify({ challenge: options.challenge, rpID }),
      300
    );

    return { options };
  });

  app.post('/api/v1/account/passkeys/register/verify', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const body = (request.body || {}) as { name?: string; response?: Record<string, unknown> };
    if (!body.response) {
      return reply.code(400).send({ error: 'validation_error', message: 'Missing WebAuthn registration response.' });
    }

    const stored = await cache.get(`webauthn_reg:${auth.user.id}`);
    if (!stored) {
      return reply.code(400).send({ error: 'challenge_expired', message: 'Passkey registration timed out.' });
    }

    const { challenge, rpID } = JSON.parse(stored) as { challenge: string; rpID: string };
    const origin = getRequestOrigin(request, config.issuerUrl);

    try {
      const verification = await verifyRegistrationResponse({
        response: body.response as never,
        expectedChallenge: challenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
      });

      if (!verification.verified || !verification.registrationInfo) {
        return reply.code(400).send({ error: 'verification_failed', message: 'Could not verify passkey.' });
      }

      const { credential, credentialDeviceType, credentialBackedUp, aaguid } = verification.registrationInfo;
      const id = generateId('pk');
      const passkeyName = (body.name || 'Security Key / Passkey').trim().slice(0, 64);

      await db.query(
        `INSERT INTO passkeys
           (id, user_id, credential_id, public_key, counter, transports, device_type, backed_up, name, aaguid)
         VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10)`,
        [
          id,
          auth.user.id,
          credential.id,
          Buffer.from(credential.publicKey).toString('base64url'),
          credential.counter,
          JSON.stringify(credential.transports || []),
          credentialDeviceType,
          credentialBackedUp,
          passkeyName,
          aaguid || null,
        ]
      );

      await cache.del(`webauthn_reg:${auth.user.id}`);
      await recordSecurityEvent(db, {
        userId: auth.user.id,
        eventType: 'passkey_registered',
        severity: 'high',
        ipAddress: getClientIp(request),
        userAgent: request.headers['user-agent'] || 'Unknown',
        metadata: { name: passkeyName, deviceType: credentialDeviceType },
      });

      return reply.code(201).send({ registered: true, id, name: passkeyName });
    } catch (err) {
      return reply.code(400).send({
        error: 'webauthn_error',
        message: err instanceof Error ? err.message : 'Passkey registration verification failed.',
      });
    }
  });

  app.delete('/api/v1/account/passkeys/:id', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;
    const { id } = request.params as { id: string };
    const res = await db.query(`DELETE FROM passkeys WHERE id = $1 AND user_id = $2 RETURNING id`, [
      id,
      auth.user.id,
    ]);
    if (res.rows.length === 0) {
      return reply.code(404).send({ error: 'not_found', message: 'Passkey not found.' });
    }
    await recordSecurityEvent(db, {
      userId: auth.user.id,
      eventType: 'passkey_removed',
      severity: 'warning',
      ipAddress: getClientIp(request),
      userAgent: request.headers['user-agent'] || 'Unknown',
      metadata: { passkeyId: id },
    });
    return { deleted: true };
  });

  // 9. Your Devices & Active Sessions
  app.get('/api/v1/account/sessions', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const res = await db.query<{
      id: string;
      ip_address: string;
      user_agent: string;
      mfa_verified: boolean;
      is_suspicious: boolean;
      expires_at: string;
      last_active_at: string;
      created_at: string;
      device_name: string | null;
      browser: string | null;
      os: string | null;
      location_hint: string | null;
      is_trusted: boolean | null;
    }>(
      `SELECT
         s.id, s.ip_address, s.user_agent, s.mfa_verified, s.is_suspicious,
         s.expires_at, s.last_active_at, s.created_at,
         d.device_name, d.browser, d.os, d.location_hint, d.is_trusted
       FROM sessions s
       LEFT JOIN device_sessions d ON d.session_id = s.id
       WHERE s.user_id = $1 AND s.revoked_at IS NULL AND s.expires_at > NOW()
       ORDER BY s.last_active_at DESC`,
      [auth.user.id]
    );

    return {
      sessions: res.rows.map((row) => ({
        ...row,
        isCurrent: row.id === auth.sessionId,
      })),
    };
  });

  app.delete('/api/v1/account/sessions/:id', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;
    const { id } = request.params as { id: string };

    await db.query(`UPDATE sessions SET revoked_at = NOW() WHERE id = $1 AND user_id = $2`, [
      id,
      auth.user.id,
    ]);
    await recordSecurityEvent(db, {
      userId: auth.user.id,
      eventType: 'session_revoked_remote',
      severity: 'info',
      ipAddress: getClientIp(request),
      userAgent: request.headers['user-agent'] || 'Unknown',
      metadata: { revokedSessionId: id },
    });

    if (id === auth.sessionId) {
      clearSessionCookie(request, reply);
    }

    return { revoked: true, signedOutCurrent: id === auth.sessionId };
  });

  app.post('/api/v1/account/sessions/revoke-others', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const body = (request.body || {}) as { includeCurrent?: boolean };
    const includeCurrent = Boolean(body.includeCurrent);

    const res = includeCurrent
      ? await db.query(
          `UPDATE sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL RETURNING id`,
          [auth.user.id]
        )
      : await db.query(
          `UPDATE sessions SET revoked_at = NOW() WHERE user_id = $1 AND id != $2 AND revoked_at IS NULL RETURNING id`,
          [auth.user.id, auth.sessionId]
        );

    await recordSecurityEvent(db, {
      userId: auth.user.id,
      eventType: includeCurrent ? 'all_sessions_revoked' : 'other_sessions_revoked',
      severity: 'warning',
      ipAddress: getClientIp(request),
      userAgent: request.headers['user-agent'] || 'Unknown',
      metadata: { count: res.rows.length },
    });

    if (includeCurrent) {
      clearSessionCookie(request, reply);
    }

    return { revokedCount: res.rows.length, signedOutCurrent: includeCurrent };
  });

  // 10. Connected Applications & OAuth Consent Grants
  app.get('/api/v1/account/applications', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const res = await db.query(
      `SELECT
         g.id AS grant_id, g.scopes, g.membership_role, g.business_context,
         g.granted_at, g.last_used_at,
         c.id AS client_row_id, c.client_id, c.name, c.description, c.homepage_url, c.client_type
       FROM application_grants g
       INNER JOIN oauth_clients c ON c.id = g.client_id
       WHERE g.user_id = $1 AND g.revoked_at IS NULL
       ORDER BY g.last_used_at DESC`,
      [auth.user.id]
    );

    return { applications: res.rows };
  });

  app.delete('/api/v1/account/applications/:clientRowId', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;
    const { clientRowId } = request.params as { clientRowId: string };

    await db.withTransaction(async (tx) => {
      await tx.query(
        `UPDATE application_grants SET revoked_at = NOW() WHERE user_id = $1 AND client_id = $2`,
        [auth.user.id, clientRowId]
      );
      await tx.query(
        `UPDATE access_tokens SET revoked_at = NOW() WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL`,
        [auth.user.id, clientRowId]
      );
      await tx.query(
        `UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL`,
        [auth.user.id, clientRowId]
      );
      await tx.query(
        `INSERT INTO consent_records (id, user_id, client_id, scopes, action, ip_address, user_agent)
         VALUES ($1, $2, $3, '[]'::jsonb, 'revoked', $4, $5)`,
        [
          generateId('cns'),
          auth.user.id,
          clientRowId,
          getClientIp(request),
          request.headers['user-agent'] || 'Unknown',
        ]
      );
      await recordSecurityEvent(tx, {
        userId: auth.user.id,
        clientId: clientRowId,
        eventType: 'application_grant_revoked',
        severity: 'info',
        ipAddress: getClientIp(request),
        userAgent: request.headers['user-agent'] || 'Unknown',
      });
    });

    return { revoked: true };
  });

  // 11. Account Activity & Security Events
  app.get('/api/v1/account/activity', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const filter = (request.query as { filter?: string })?.filter || 'all';
    const suspiciousOnly = filter === 'suspicious';

    const res = await db.query(
      suspiciousOnly
        ? `SELECT id, event_type, severity, ip_address, user_agent, metadata, is_suspicious, acknowledged_at, created_at
           FROM security_events WHERE user_id = $1 AND is_suspicious = TRUE ORDER BY created_at DESC LIMIT 60`
        : `SELECT id, event_type, severity, ip_address, user_agent, metadata, is_suspicious, acknowledged_at, created_at
           FROM security_events WHERE user_id = $1 ORDER BY created_at DESC LIMIT 60`,
      [auth.user.id]
    );

    return { events: res.rows };
  });

  app.post('/api/v1/account/activity/:id/acknowledge', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;
    const { id } = request.params as { id: string };
    await db.query(
      `UPDATE security_events SET acknowledged_at = NOW() WHERE id = $1 AND user_id = $2`,
      [id, auth.user.id]
    );
    return { acknowledged: true };
  });

  // 12. Privacy & Personal Data Export
  app.get('/api/v1/account/export', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const [emails, usernames, passkeys, grants, consents, events] = await Promise.all([
      db.query(`SELECT email, is_primary, is_verified, verified_at, created_at FROM user_emails WHERE user_id = $1`, [
        auth.user.id,
      ]),
      db.query(`SELECT username, is_current, created_at, released_at FROM usernames WHERE user_id = $1`, [
        auth.user.id,
      ]),
      db.query(`SELECT name, device_type, backed_up, created_at, last_used_at FROM passkeys WHERE user_id = $1`, [
        auth.user.id,
      ]),
      db.query(
        `SELECT c.name AS application, g.scopes, g.granted_at, g.last_used_at, g.revoked_at
         FROM application_grants g INNER JOIN oauth_clients c ON c.id = g.client_id WHERE g.user_id = $1`,
        [auth.user.id]
      ),
      db.query(
        `SELECT c.name AS application, cr.scopes, cr.action, cr.created_at
         FROM consent_records cr INNER JOIN oauth_clients c ON c.id = cr.client_id WHERE cr.user_id = $1 ORDER BY cr.created_at DESC`,
        [auth.user.id]
      ),
      db.query(
        `SELECT event_type, severity, ip_address, is_suspicious, created_at
         FROM security_events WHERE user_id = $1 ORDER BY created_at DESC LIMIT 200`,
        [auth.user.id]
      ),
    ]);

    await recordSecurityEvent(db, {
      userId: auth.user.id,
      eventType: 'personal_data_exported',
      severity: 'info',
      ipAddress: getClientIp(request),
      userAgent: request.headers['user-agent'] || 'Unknown',
    });

    return {
      exportedAt: new Date().toISOString(),
      identity: auth.user,
      emails: emails.rows,
      usernameHistory: usernames.rows,
      passkeys: passkeys.rows,
      applicationGrants: grants.rows,
      consentHistory: consents.rows,
      recentSecurityActivity: events.rows,
    };
  });

  // 13. Account Deletion (Password-verified)
  app.post('/api/v1/account/delete', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const body = (request.body || {}) as { password?: string; confirmation?: string };
    if (body.confirmation !== 'DELETE') {
      return reply.code(400).send({
        error: 'confirmation_required',
        message: 'Type DELETE to confirm permanent account deletion.',
      });
    }

    const credRes = await db.query<{ password_hash: string }>(
      `SELECT password_hash FROM credentials WHERE user_id = $1 LIMIT 1`,
      [auth.user.id]
    );
    if (!body.password || !credRes.rows[0] || !(await verifyPassword(credRes.rows[0].password_hash, body.password))) {
      return reply.code(401).send({ error: 'invalid_password', message: 'Password confirmation failed.' });
    }

    await db.withTransaction(async (tx) => {
      await tx.query(
        `UPDATE users SET status = 'deleted', deleted_at = NOW(), updated_at = NOW() WHERE id = $1`,
        [auth.user.id]
      );
      await tx.query(`UPDATE sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, [
        auth.user.id,
      ]);
      await tx.query(`UPDATE access_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, [
        auth.user.id,
      ]);
      await tx.query(`UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, [
        auth.user.id,
      ]);
      await tx.query(`UPDATE application_grants SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, [
        auth.user.id,
      ]);
      await recordSecurityEvent(tx, {
        userId: auth.user.id,
        eventType: 'account_deleted',
        severity: 'critical',
        ipAddress: getClientIp(request),
        userAgent: request.headers['user-agent'] || 'Unknown',
      });
    });

    clearSessionCookie(request, reply);
    return { deleted: true };
  });
}
