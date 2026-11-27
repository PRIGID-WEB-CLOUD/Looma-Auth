import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import * as OTPAuth from 'otpauth';
import {
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type AuthenticatorTransport,
} from '@simplewebauthn/server';
import type { AppConfig } from '../config.ts';
import type { DatabaseClient } from '../db/client.ts';
import type { EphemeralStore } from '../services/cache.ts';
import type { MailerService } from '../services/mailer.ts';
import {
  decryptSecret,
  evaluatePasswordStrength,
  generateId,
  generateLoomaUid,
  generateOpaqueToken,
  hashOpaqueToken,
  hashPassword,
  normalizeRecoveryCode,
  timingSafeEqualStrings,
  verifyPassword,
} from '../services/crypto.ts';
import { getIdentityPolicies } from '../services/policies.ts';
import { detectSuspiciousSignIn, recordAuditLog, recordSecurityEvent } from '../services/audit.ts';
import { parseAvatarDataUri } from '../services/avatar.ts';
import { resolveRequestOrigin, resolveWebAuthnContext } from '../services/origin.ts';
import {
  clearSessionCookie,
  createUserSession,
  getClientIp,
  requireAuthenticatedSession,
  resolveSession,
  setSessionCookie,
} from '../services/sessions.ts';

export interface AuthRouteDeps {
  db: DatabaseClient;
  config: AppConfig;
  cache: EphemeralStore;
  mailer: MailerService;
}

const registerSchema = z.object({
  firstName: z.string().trim().min(1).max(80),
  lastName: z.string().trim().min(1).max(80),
  username: z
    .string()
    .trim()
    .min(3)
    .max(32)
    .regex(/^[a-zA-Z0-9._-]+$/, 'Username may only contain letters, numbers, dots, underscores, and hyphens'),
  email: z.string().trim().email().max(255),
  password: z.string().min(8).max(128),
  dateOfBirth: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/, 'Date of birth must be YYYY-MM-DD')
    .optional()
    .or(z.literal('')),
  accountType: z.enum(['personal', 'business']).optional(),
  businessName: z.string().trim().max(120).optional(),
  role: z.enum(['user', 'developer']).optional(),
});

const loginSchema = z.object({
  identifier: z.string().trim().min(1).max(255),
  password: z.string().min(1).max(128),
});

const mfaVerifySchema = z.object({
  mfaTicket: z.string().min(10),
  code: z.string().trim().min(6).max(32),
  useRecoveryCode: z.boolean().optional(),
});

const bootstrapAdminSchema = z.object({
  firstName: z.string().trim().min(1).max(80),
  lastName: z.string().trim().min(1).max(80),
  username: z
    .string()
    .trim()
    .min(3)
    .max(32)
    .regex(/^[a-zA-Z0-9._-]+$/),
  email: z.string().trim().email().max(255),
  password: z.string().min(8).max(128),
  bootstrapSecret: z.string().optional(),
});

export async function registerAuthRoutes(app: FastifyInstance, deps: AuthRouteDeps): Promise<void> {
  const { db, config, cache, mailer } = deps;

  app.get('/api/v1/health', async () => {
    await db.query('SELECT 1');
    return {
      status: 'ok',
      service: 'looma-auth',
      database: db.driver,
      cache: cache.backend,
      timestamp: new Date().toISOString(),
    };
  });

  // Public Avatar Endpoint (serves locally uploaded raster avatars for compact OIDC picture URLs)
  app.get('/api/v1/avatars/:loomaUid', async (request, reply) => {
    const { loomaUid } = request.params as { loomaUid: string };
    if (!loomaUid || loomaUid.length > 64) {
      return reply.code(404).send({ error: 'not_found' });
    }
    const res = await db.query<{ avatar_url: string | null }>(
      `SELECT avatar_url FROM users WHERE looma_uid = $1 AND status = 'active' LIMIT 1`,
      [loomaUid]
    );
    const avatar = res.rows[0]?.avatar_url;
    if (!avatar || !avatar.startsWith('data:image/')) {
      return reply.code(404).send({ error: 'not_found' });
    }
    const parsed = parseAvatarDataUri(avatar);
    if (!parsed) {
      return reply.code(404).send({ error: 'not_found' });
    }
    return reply
      .code(200)
      .header('Content-Type', parsed.mimeType)
      .header('X-Content-Type-Options', 'nosniff')
      .header('Cache-Control', 'public, max-age=300')
      .send(parsed.buffer);
  });

  app.get('/api/v1/bootstrap/status', async () => {
    const res = await db.query<{ count: string }>(
      `SELECT COUNT(*)::text AS count FROM users WHERE role = 'super_admin' AND status != 'deleted'`
    );
    const hasAdmin = Number(res.rows[0]?.count || 0) > 0;
    return {
      initialized: hasAdmin,
      requiresBootstrapSecret: Boolean(config.adminBootstrapSecret),
    };
  });

  app.post('/api/v1/bootstrap/admin', async (request, reply) => {
    const parsed = bootstrapAdminSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        message: parsed.error.issues[0]?.message || 'Invalid bootstrap payload.',
      });
    }

    if (config.adminBootstrapSecret) {
      if (
        !parsed.data.bootstrapSecret ||
        !timingSafeEqualStrings(parsed.data.bootstrapSecret, config.adminBootstrapSecret)
      ) {
        return reply.code(403).send({
          error: 'invalid_bootstrap_secret',
          message: 'Valid bootstrap secret is required to initialize platform administrator.',
        });
      }
    }

    const policies = await getIdentityPolicies(db);
    const strength = evaluatePasswordStrength(parsed.data.password, policies.min_password_length);
    if (!strength.valid) {
      return reply.code(400).send({
        error: 'weak_password',
        message: strength.feedback[0] || 'Password does not meet security policy.',
        feedback: strength.feedback,
      });
    }

    const existingAdmin = await db.query<{ id: string }>(
      `SELECT id FROM users WHERE role = 'super_admin' AND status != 'deleted' LIMIT 1`
    );
    if (existingAdmin.rows.length > 0) {
      return reply.code(409).send({
        error: 'already_initialized',
        message: 'Platform administrator has already been initialized.',
      });
    }

    const normEmail = parsed.data.email.toLowerCase();
    const normUsername = parsed.data.username.toLowerCase();

    const dupEmail = await db.query(`SELECT id FROM user_emails WHERE normalized_email = $1`, [normEmail]);
    if (dupEmail.rows.length > 0) {
      return reply.code(409).send({ error: 'email_taken', message: 'Email address is already registered.' });
    }
    const dupUser = await db.query(`SELECT id FROM usernames WHERE normalized_username = $1`, [normUsername]);
    if (dupUser.rows.length > 0) {
      return reply.code(409).send({ error: 'username_taken', message: 'Username is already taken.' });
    }

    const userId = generateId('usr');
    const loomaUid = generateLoomaUid();
    const passwordHash = await hashPassword(parsed.data.password);
    const displayName = `${parsed.data.firstName} ${parsed.data.lastName}`.trim();
    const ipAddress = getClientIp(request);
    const userAgent = request.headers['user-agent'] || 'Unknown';

    await db.withTransaction(async (tx) => {
      const recheck = await tx.query<{ id: string }>(
        `SELECT id FROM users WHERE role = 'super_admin' AND status != 'deleted' LIMIT 1`
      );
      if (recheck.rows.length > 0) {
        throw new Error('ALREADY_INITIALIZED');
      }

      await tx.query(
        `INSERT INTO users (id, looma_uid, first_name, last_name, display_name, status, role, email_verified)
         VALUES ($1, $2, $3, $4, $5, 'active', 'super_admin', TRUE)`,
        [userId, loomaUid, parsed.data.firstName, parsed.data.lastName, displayName]
      );

      await tx.query(
        `INSERT INTO user_emails (id, user_id, email, normalized_email, is_primary, is_verified, verified_at)
         VALUES ($1, $2, $3, $4, TRUE, TRUE, NOW())`,
        [generateId('eml'), userId, parsed.data.email, normEmail]
      );

      await tx.query(
        `INSERT INTO usernames (id, user_id, username, normalized_username, is_current)
         VALUES ($1, $2, $3, $4, TRUE)`,
        [generateId('unm'), userId, parsed.data.username, normUsername]
      );

      await tx.query(
        `INSERT INTO credentials (id, user_id, type, password_hash, hash_algorithm)
         VALUES ($1, $2, 'password', $3, 'argon2id')`,
        [generateId('crd'), userId, passwordHash]
      );

      await recordSecurityEvent(tx, {
        userId,
        eventType: 'admin_bootstrapped',
        severity: 'high',
        ipAddress,
        userAgent,
        metadata: { loomaUid, role: 'super_admin' },
      });

      await recordAuditLog(tx, {
        actorUserId: userId,
        actorRole: 'super_admin',
        action: 'platform.admin_bootstrap',
        targetType: 'user',
        targetId: userId,
        reason: 'Initial platform administrator claimed',
        afterState: { loomaUid, role: 'super_admin' },
        ipAddress,
      });
    });

    const session = await createUserSession(db, config, {
      userId,
      ipAddress,
      userAgent,
      mfaVerified: false,
      isSuspicious: false,
    });
    setSessionCookie(request, reply, session.rawToken, session.ttlSeconds);

    return reply.code(201).send({
      user: {
        id: userId,
        loomaUid,
        firstName: parsed.data.firstName,
        lastName: parsed.data.lastName,
        displayName,
        username: parsed.data.username,
        email: parsed.data.email,
        role: 'super_admin',
        emailVerified: true,
      },
      csrfToken: session.csrfToken,
    });
  });

  app.get('/api/v1/auth/username-available', async (request) => {
    const q = (request.query as { username?: string })?.username?.trim() || '';
    if (q.length < 3 || !/^[a-zA-Z0-9._-]+$/.test(q)) {
      return { available: false, reason: 'Invalid username format' };
    }
    const existing = await db.query(
      `SELECT id FROM usernames WHERE normalized_username = $1 LIMIT 1`,
      [q.toLowerCase()]
    );
    return { available: existing.rows.length === 0 };
  });

  app.post('/api/v1/auth/register', async (request, reply) => {
    const ipAddress = getClientIp(request);
    const rl = await cache.incrementWindow(`register:${ipAddress}`, 60);
    if (rl.count > 20) {
      return reply.code(429).send({
        error: 'rate_limited',
        message: 'Too many registration attempts. Please try again shortly.',
      });
    }

    const parsed = registerSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        message: parsed.error.issues[0]?.message || 'Invalid registration data.',
      });
    }

    const policies = await getIdentityPolicies(db);
    const strength = evaluatePasswordStrength(parsed.data.password, policies.min_password_length);
    if (!strength.valid) {
      return reply.code(400).send({
        error: 'weak_password',
        message: strength.feedback[0] || 'Password does not meet security policy.',
        feedback: strength.feedback,
      });
    }

    const normEmail = parsed.data.email.toLowerCase();
    const normUsername = parsed.data.username.toLowerCase();

    const dupEmail = await db.query(
      `SELECT id FROM user_emails WHERE normalized_email = $1 LIMIT 1`,
      [normEmail]
    );
    if (dupEmail.rows.length > 0) {
      return reply.code(409).send({
        error: 'email_exists',
        message: 'An account with this email address already exists.',
      });
    }

    const dupUsername = await db.query(
      `SELECT id FROM usernames WHERE normalized_username = $1 LIMIT 1`,
      [normUsername]
    );
    if (dupUsername.rows.length > 0) {
      return reply.code(409).send({
        error: 'username_exists',
        message: 'This username is already reserved or in use.',
      });
    }

    const userId = generateId('usr');
    const loomaUid = generateLoomaUid();
    const passwordHash = await hashPassword(parsed.data.password);
    const verifyToken = generateOpaqueToken(32);
    const verifyTokenHash = hashOpaqueToken(verifyToken, config.tokenPepper);
    const verifyExpires = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
    const displayName = `${parsed.data.firstName} ${parsed.data.lastName}`.trim();
    const userAgent = request.headers['user-agent'] || 'Unknown';
    const accountType = parsed.data.accountType || 'personal';
    const businessName = accountType === 'business' ? parsed.data.businessName || null : null;
    const assignedRole = parsed.data.role === 'developer' ? 'developer' : 'user';

    await db.withTransaction(async (tx) => {
      await tx.query(
        `INSERT INTO users
           (id, looma_uid, first_name, last_name, display_name, date_of_birth, status, role, account_type, business_name, email_verified)
         VALUES ($1, $2, $3, $4, $5, $6, 'active', $7, $8, $9, FALSE)`,
        [
          userId,
          loomaUid,
          parsed.data.firstName,
          parsed.data.lastName,
          displayName,
          parsed.data.dateOfBirth || null,
          assignedRole,
          accountType,
          businessName,
        ]
      );

      await tx.query(
        `INSERT INTO user_emails
           (id, user_id, email, normalized_email, is_primary, is_verified, verification_token_hash, verification_expires_at)
         VALUES ($1, $2, $3, $4, TRUE, FALSE, $5, $6)`,
        [generateId('eml'), userId, parsed.data.email, normEmail, verifyTokenHash, verifyExpires]
      );

      await tx.query(
        `INSERT INTO usernames (id, user_id, username, normalized_username, is_current)
         VALUES ($1, $2, $3, $4, TRUE)`,
        [generateId('unm'), userId, parsed.data.username, normUsername]
      );

      await tx.query(
        `INSERT INTO credentials (id, user_id, type, password_hash, hash_algorithm)
         VALUES ($1, $2, 'password', $3, 'argon2id')`,
        [generateId('crd'), userId, passwordHash]
      );

      await tx.query(
        `INSERT INTO account_recovery_requests (id, user_id, type, token_hash, ip_address, expires_at)
         VALUES ($1, $2, 'email_verification', $3, $4, $5)`,
        [generateId('rec'), userId, verifyTokenHash, ipAddress, verifyExpires]
      );

      await recordSecurityEvent(tx, {
        userId,
        eventType: 'account_registered',
        severity: 'info',
        ipAddress,
        userAgent,
        metadata: { loomaUid, accountType, role: assignedRole },
      });
    });

    const origin = resolveRequestOrigin(request, config.issuerUrl);
    const verifyUrl = `${origin}/verify-email?token=${encodeURIComponent(verifyToken)}`;
    await mailer.send({
      to: parsed.data.email,
      subject: 'Verify your Looma Auth email address',
      template: 'email_verification',
      text: `Welcome to Looma, ${parsed.data.firstName}.\n\nVerify your email address by visiting:\n${verifyUrl}\n\nThis link expires in 24 hours.`,
      actionUrl: verifyUrl,
    });

    const session = await createUserSession(db, config, {
      userId,
      ipAddress,
      userAgent,
      mfaVerified: false,
      isSuspicious: false,
    });
    setSessionCookie(request, reply, session.rawToken, session.ttlSeconds);

    return reply.code(201).send({
      user: {
        id: userId,
        loomaUid,
        firstName: parsed.data.firstName,
        lastName: parsed.data.lastName,
        displayName,
        username: parsed.data.username,
        email: parsed.data.email,
        emailVerified: false,
        role: assignedRole,
        accountType,
        businessName,
      },
      csrfToken: session.csrfToken,
      verificationEmailSent: true,
      ...(config.isProduction ? {} : { devVerificationToken: verifyToken }),
    });
  });

  app.post('/api/v1/auth/login', async (request, reply) => {
    const ipAddress = getClientIp(request);
    const userAgent = request.headers['user-agent'] || 'Unknown';
    const rl = await cache.incrementWindow(`login:${ipAddress}`, 60);
    if (rl.count > 30) {
      return reply.code(429).send({
        error: 'rate_limited',
        message: 'Too many sign-in attempts from this network. Please wait a minute.',
      });
    }

    const parsed = loginSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        message: 'Please enter both your email or username and password.',
      });
    }

    const normalized = parsed.data.identifier.toLowerCase();
    const userRes = await db.query<{
      id: string;
      looma_uid: string;
      first_name: string;
      last_name: string;
      display_name: string;
      status: string;
      role: string;
      email_verified: boolean;
      requires_password_migration: boolean;
      password_hash: string;
      failed_attempts: number;
      locked_until: string | null;
      primary_email: string;
      current_username: string;
    }>(
      `SELECT
         u.id, u.looma_uid, u.first_name, u.last_name, u.display_name, u.status, u.role,
         u.email_verified, u.requires_password_migration,
         c.password_hash, c.failed_attempts, c.locked_until,
         (SELECT ue.email FROM user_emails ue WHERE ue.user_id = u.id AND ue.is_primary = TRUE LIMIT 1) AS primary_email,
         (SELECT un.username FROM usernames un WHERE un.user_id = u.id AND un.is_current = TRUE LIMIT 1) AS current_username
       FROM users u
       INNER JOIN credentials c ON c.user_id = u.id
       LEFT JOIN user_emails ue2 ON ue2.user_id = u.id AND ue2.normalized_email = $1
       LEFT JOIN usernames un2 ON un2.user_id = u.id AND un2.is_current = TRUE AND un2.normalized_username = $1
       WHERE (ue2.id IS NOT NULL OR un2.id IS NOT NULL)
         AND u.status != 'deleted'
       LIMIT 1`,
      [normalized]
    );

    const account = userRes.rows[0];
    if (!account) {
      await recordSecurityEvent(db, {
        userId: null,
        eventType: 'login_failed_unknown_identifier',
        severity: 'warning',
        ipAddress,
        userAgent,
        metadata: { identifierHint: normalized.slice(0, 3) + '***' },
      });
      return reply.code(401).send({
        error: 'invalid_credentials',
        message: 'Invalid email, username, or password.',
      });
    }

    if (account.status === 'suspended') {
      await recordSecurityEvent(db, {
        userId: account.id,
        eventType: 'login_blocked_suspended',
        severity: 'warning',
        ipAddress,
        userAgent,
      });
      return reply.code(403).send({
        error: 'account_suspended',
        message: 'This account has been suspended by Looma administration.',
      });
    }

    if (account.requires_password_migration) {
      return reply.code(403).send({
        error: 'migration_password_reset_required',
        message:
          'Your legacy account has been imported to Looma Auth. Please use Account Recovery to set your new password.',
      });
    }

    if (account.locked_until && new Date(account.locked_until).getTime() > Date.now()) {
      const remainingMin = Math.max(
        1,
        Math.ceil((new Date(account.locked_until).getTime() - Date.now()) / 60_000)
      );
      await recordSecurityEvent(db, {
        userId: account.id,
        eventType: 'login_blocked_locked_out',
        severity: 'high',
        ipAddress,
        userAgent,
        isSuspicious: true,
      });
      return reply.code(423).send({
        error: 'account_locked',
        message: `Account temporarily locked due to repeated failed sign-in attempts. Try again in ${remainingMin} minute(s).`,
      });
    }

    const passwordValid = await verifyPassword(account.password_hash, parsed.data.password);
    const policies = await getIdentityPolicies(db);

    if (!passwordValid) {
      const nextAttempts = account.failed_attempts + 1;
      const shouldLock = nextAttempts >= policies.max_login_attempts;
      const lockedUntil = shouldLock
        ? new Date(Date.now() + policies.lockout_minutes * 60_000).toISOString()
        : null;

      await db.query(
        `UPDATE credentials
         SET failed_attempts = $1, locked_until = $2, updated_at = NOW()
         WHERE user_id = $3`,
        [nextAttempts, lockedUntil, account.id]
      );

      await recordSecurityEvent(db, {
        userId: account.id,
        eventType: shouldLock ? 'account_locked_brute_force' : 'login_failed_password',
        severity: shouldLock ? 'high' : 'warning',
        ipAddress,
        userAgent,
        isSuspicious: shouldLock,
        metadata: { failedAttempts: nextAttempts, maxAllowed: policies.max_login_attempts },
      });

      if (shouldLock && account.primary_email) {
        await mailer.send({
          to: account.primary_email,
          subject: 'Security alert: Temporary Looma account lockout',
          template: 'security_alert',
          text: `Multiple unsuccessful sign-in attempts triggered a temporary ${policies.lockout_minutes}-minute lockout on your Looma account from IP ${ipAddress}.`,
        });
      }

      return reply.code(shouldLock ? 423 : 401).send({
        error: shouldLock ? 'account_locked' : 'invalid_credentials',
        message: shouldLock
          ? `Too many failed attempts. Account locked for ${policies.lockout_minutes} minutes.`
          : 'Invalid email, username, or password.',
      });
    }

    // Password succeeded -> reset failed counter
    await db.query(
      `UPDATE credentials SET failed_attempts = 0, locked_until = NULL, updated_at = NOW() WHERE user_id = $1`,
      [account.id]
    );

    const suspicious = await detectSuspiciousSignIn(db, account.id, ipAddress, userAgent);

    // Check if user has verified TOTP MFA enabled
    const mfaRes = await db.query<{ id: string }>(
      `SELECT id FROM mfa_methods WHERE user_id = $1 AND is_verified = TRUE LIMIT 1`,
      [account.id]
    );

    if (mfaRes.rows.length > 0) {
      const mfaTicket = generateOpaqueToken(32);
      await cache.set(
        `mfa_ticket:${mfaTicket}`,
        JSON.stringify({
          userId: account.id,
          ipAddress,
          userAgent,
          isSuspicious: suspicious.isSuspicious,
          reasons: suspicious.reasons,
        }),
        300
      );

      await recordSecurityEvent(db, {
        userId: account.id,
        eventType: 'login_mfa_challenge_issued',
        severity: 'info',
        ipAddress,
        userAgent,
        isSuspicious: suspicious.isSuspicious,
      });

      return reply.code(200).send({
        mfaRequired: true,
        mfaTicket,
        methods: ['totp', 'recovery_code'],
      });
    }

    const session = await createUserSession(db, config, {
      userId: account.id,
      ipAddress,
      userAgent,
      mfaVerified: false,
      isSuspicious: suspicious.isSuspicious,
    });

    await recordSecurityEvent(db, {
      userId: account.id,
      eventType: suspicious.isSuspicious ? 'suspicious_login_detected' : 'login_success',
      severity: suspicious.isSuspicious ? 'high' : 'info',
      ipAddress,
      userAgent,
      isSuspicious: suspicious.isSuspicious,
      metadata: suspicious.isSuspicious ? { reasons: suspicious.reasons } : { method: 'password' },
    });

    if (suspicious.isSuspicious && account.primary_email) {
      await mailer.send({
        to: account.primary_email,
        subject: 'New sign-in detected on your Looma account',
        template: 'security_alert',
        text: `We noticed a sign-in from an unrecognized network or device (${ipAddress}). Review your Security Center if this was not you.`,
      });
    }

    setSessionCookie(request, reply, session.rawToken, session.ttlSeconds);

    return reply.code(200).send({
      mfaRequired: false,
      csrfToken: session.csrfToken,
      user: {
        id: account.id,
        loomaUid: account.looma_uid,
        firstName: account.first_name,
        lastName: account.last_name,
        displayName: account.display_name,
        username: account.current_username,
        email: account.primary_email,
        emailVerified: account.email_verified,
        role: account.role,
      },
    });
  });

  app.post('/api/v1/auth/mfa/verify', async (request, reply) => {
    const parsed = mfaVerifySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'validation_error', message: 'Verification code is required.' });
    }

    const rawTicket = await cache.get(`mfa_ticket:${parsed.data.mfaTicket}`);
    if (!rawTicket) {
      return reply.code(401).send({
        error: 'mfa_ticket_expired',
        message: 'Your two-step verification session expired. Please sign in again.',
      });
    }

    const ticket = JSON.parse(rawTicket) as {
      userId: string;
      ipAddress: string;
      userAgent: string;
      isSuspicious: boolean;
      reasons: string[];
    };

    let verified = false;
    let methodUsed: 'totp' | 'recovery_code' = 'totp';

    if (parsed.data.useRecoveryCode) {
      methodUsed = 'recovery_code';
      const normalizedCode = normalizeRecoveryCode(parsed.data.code);
      const expectedHash = hashOpaqueToken(normalizedCode, config.tokenPepper);
      const rcRes = await db.query<{ id: string }>(
        `SELECT id FROM recovery_codes WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL LIMIT 1`,
        [ticket.userId, expectedHash]
      );
      if (rcRes.rows.length > 0) {
        await db.query(`UPDATE recovery_codes SET used_at = NOW() WHERE id = $1`, [rcRes.rows[0].id]);
        verified = true;
      }
    } else {
      const mfaRes = await db.query<{ id: string; secret_encrypted: string }>(
        `SELECT id, secret_encrypted FROM mfa_methods WHERE user_id = $1 AND type = 'totp' AND is_verified = TRUE LIMIT 1`,
        [ticket.userId]
      );
      if (mfaRes.rows.length > 0) {
        const secretBase32 = decryptSecret(
          mfaRes.rows[0].secret_encrypted,
          config.encryptionMasterKey,
          'totp-secret'
        );
        const totp = new OTPAuth.TOTP({
          issuer: 'Looma Auth',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
          secret: OTPAuth.Secret.fromBase32(secretBase32),
        });
        const delta = totp.validate({ token: parsed.data.code.replace(/\s+/g, ''), window: 1 });
        if (delta !== null) {
          verified = true;
          await db.query(`UPDATE mfa_methods SET last_used_at = NOW() WHERE id = $1`, [mfaRes.rows[0].id]);
        }
      }
    }

    if (!verified) {
      await recordSecurityEvent(db, {
        userId: ticket.userId,
        eventType: 'mfa_verification_failed',
        severity: 'warning',
        ipAddress: ticket.ipAddress,
        userAgent: ticket.userAgent,
        metadata: { methodUsed },
      });
      return reply.code(401).send({
        error: 'invalid_mfa_code',
        message: 'Invalid verification code. Please check your authenticator app or recovery code.',
      });
    }

    await cache.del(`mfa_ticket:${parsed.data.mfaTicket}`);

    const session = await createUserSession(db, config, {
      userId: ticket.userId,
      ipAddress: ticket.ipAddress,
      userAgent: ticket.userAgent,
      mfaVerified: true,
      isSuspicious: ticket.isSuspicious,
    });

    await recordSecurityEvent(db, {
      userId: ticket.userId,
      eventType: 'login_success',
      severity: ticket.isSuspicious ? 'high' : 'info',
      ipAddress: ticket.ipAddress,
      userAgent: ticket.userAgent,
      isSuspicious: ticket.isSuspicious,
      metadata: { method: `password+${methodUsed}` },
    });

    setSessionCookie(request, reply, session.rawToken, session.ttlSeconds);

    return reply.code(200).send({
      authenticated: true,
      csrfToken: session.csrfToken,
    });
  });

  // WebAuthn Passkey Sign-In (Options)
  app.post('/api/v1/auth/passkeys/login/options', async (request, reply) => {
    const body = (request.body || {}) as { identifier?: string };
    const { rpID } = resolveWebAuthnContext(request, config.issuerUrl, config.webauthnRpId);

    let allowCredentials: Array<{ id: string; transports?: AuthenticatorTransport[] }> | undefined;

    if (body.identifier && body.identifier.trim().length > 0) {
      const normalized = body.identifier.trim().toLowerCase();
      const pkRes = await db.query<{ credential_id: string; transports: string[] }>(
        `SELECT p.credential_id, p.transports
         FROM passkeys p
         INNER JOIN users u ON u.id = p.user_id
         LEFT JOIN user_emails ue ON ue.user_id = u.id AND ue.normalized_email = $1
         LEFT JOIN usernames un ON un.user_id = u.id AND un.is_current = TRUE AND un.normalized_username = $1
         WHERE (ue.id IS NOT NULL OR un.id IS NOT NULL) AND u.status = 'active'`,
        [normalized]
      );
      if (pkRes.rows.length > 0) {
        allowCredentials = pkRes.rows.map((r) => ({
          id: r.credential_id,
          transports: (Array.isArray(r.transports) ? r.transports : []) as AuthenticatorTransport[],
        }));
      }
    }

    const options = await generateAuthenticationOptions({
      rpID,
      userVerification: 'preferred',
      allowCredentials,
    });

    const challengeId = generateOpaqueToken(16);
    await cache.set(`webauthn_auth:${challengeId}`, JSON.stringify({ challenge: options.challenge, rpID }), 300);

    return reply.code(200).send({ challengeId, options });
  });

  // WebAuthn Passkey Sign-In (Verify)
  app.post('/api/v1/auth/passkeys/login/verify', async (request, reply) => {
    const body = (request.body || {}) as { challengeId?: string; response?: Record<string, unknown> };
    if (!body.challengeId || !body.response || typeof body.response.id !== 'string') {
      return reply.code(400).send({ error: 'validation_error', message: 'Invalid passkey assertion payload.' });
    }

    const stored = await cache.get(`webauthn_auth:${body.challengeId}`);
    if (!stored) {
      return reply.code(400).send({ error: 'challenge_expired', message: 'Passkey challenge expired.' });
    }
    const { challenge, rpID } = JSON.parse(stored) as { challenge: string; rpID: string };

    const pkRes = await db.query<{
      id: string;
      user_id: string;
      credential_id: string;
      public_key: string;
      counter: string;
      transports: string[];
      status: string;
    }>(
      `SELECT p.id, p.user_id, p.credential_id, p.public_key, p.counter::text, p.transports, u.status
       FROM passkeys p
       INNER JOIN users u ON u.id = p.user_id
       WHERE p.credential_id = $1
       LIMIT 1`,
      [body.response.id]
    );

    const passkey = pkRes.rows[0];
    if (!passkey || passkey.status !== 'active') {
      return reply.code(401).send({ error: 'passkey_not_found', message: 'Passkey not recognized or account inactive.' });
    }

    const { expectedOrigins } = resolveWebAuthnContext(request, config.issuerUrl, config.webauthnRpId);
    try {
      const verification = await verifyAuthenticationResponse({
        response: body.response as never,
        expectedChallenge: challenge,
        expectedOrigin: expectedOrigins,
        expectedRPID: rpID,
        credential: {
          id: passkey.credential_id,
          publicKey: new Uint8Array(Buffer.from(passkey.public_key, 'base64url')),
          counter: Number(passkey.counter),
          transports: (Array.isArray(passkey.transports) ? passkey.transports : []) as AuthenticatorTransport[],
        },
      });

      if (!verification.verified) {
        return reply.code(401).send({ error: 'passkey_invalid', message: 'Passkey verification failed.' });
      }

      await cache.del(`webauthn_auth:${body.challengeId}`);
      await db.query(
        `UPDATE passkeys SET counter = $1, last_used_at = NOW() WHERE id = $2`,
        [verification.authenticationInfo.newCounter, passkey.id]
      );

      const ipAddress = getClientIp(request);
      const userAgent = request.headers['user-agent'] || 'Unknown';
      const session = await createUserSession(db, config, {
        userId: passkey.user_id,
        ipAddress,
        userAgent,
        mfaVerified: true,
        isSuspicious: false,
      });

      await recordSecurityEvent(db, {
        userId: passkey.user_id,
        eventType: 'passkey_login_success',
        severity: 'info',
        ipAddress,
        userAgent,
        metadata: { passkeyId: passkey.id },
      });

      setSessionCookie(request, reply, session.rawToken, session.ttlSeconds);
      return reply.code(200).send({ authenticated: true, csrfToken: session.csrfToken });
    } catch (err) {
      return reply.code(401).send({
        error: 'passkey_verification_error',
        message: err instanceof Error ? err.message : 'Unable to verify passkey assertion.',
      });
    }
  });

  app.post('/api/v1/auth/verify-email', async (request, reply) => {
    const body = (request.body || {}) as { token?: string };
    if (!body.token || body.token.length < 16) {
      return reply.code(400).send({ error: 'invalid_token', message: 'Verification token is missing or malformed.' });
    }

    const tokenHash = hashOpaqueToken(body.token, config.tokenPepper);
    const emailRes = await db.query<{
      id: string;
      user_id: string;
      email: string;
      is_primary: boolean;
      verification_expires_at: string | null;
    }>(
      `SELECT id, user_id, email, is_primary, verification_expires_at
       FROM user_emails
       WHERE verification_token_hash = $1
       LIMIT 1`,
      [tokenHash]
    );

    const row = emailRes.rows[0];
    if (!row) {
      return reply.code(400).send({ error: 'invalid_token', message: 'Verification link is invalid or already used.' });
    }
    if (row.verification_expires_at && new Date(row.verification_expires_at).getTime() <= Date.now()) {
      return reply.code(400).send({ error: 'token_expired', message: 'Verification link has expired. Request a new one.' });
    }

    await db.withTransaction(async (tx) => {
      await tx.query(
        `UPDATE user_emails
         SET is_verified = TRUE, verified_at = NOW(), verification_token_hash = NULL, verification_expires_at = NULL
         WHERE id = $1`,
        [row.id]
      );
      if (row.is_primary) {
        await tx.query(`UPDATE users SET email_verified = TRUE, updated_at = NOW() WHERE id = $1`, [row.user_id]);
      }
      await tx.query(
        `UPDATE account_recovery_requests SET consumed_at = NOW() WHERE token_hash = $1`,
        [tokenHash]
      );
      await recordSecurityEvent(tx, {
        userId: row.user_id,
        eventType: 'email_verified',
        severity: 'info',
        ipAddress: getClientIp(request),
        userAgent: request.headers['user-agent'] || 'Unknown',
        metadata: { email: row.email },
      });
    });

    return reply.code(200).send({ verified: true, email: row.email });
  });

  app.post('/api/v1/auth/forgot-password', async (request, reply) => {
    const ipAddress = getClientIp(request);
    const rl = await cache.incrementWindow(`forgot:${ipAddress}`, 60);
    if (rl.count > 10) {
      return reply.code(429).send({ error: 'rate_limited', message: 'Too many recovery requests.' });
    }

    const body = (request.body || {}) as { email?: string };
    const email = body.email?.trim().toLowerCase() || '';
    if (!email || !email.includes('@')) {
      return reply.code(400).send({ error: 'validation_error', message: 'Enter a valid email address.' });
    }

    const userRes = await db.query<{ user_id: string; email: string; first_name: string }>(
      `SELECT ue.user_id, ue.email, u.first_name
       FROM user_emails ue
       INNER JOIN users u ON u.id = ue.user_id
       WHERE ue.normalized_email = $1 AND u.status != 'deleted'
       LIMIT 1`,
      [email]
    );

    let devToken: string | undefined;
    if (userRes.rows.length > 0) {
      const target = userRes.rows[0];
      const rawToken = generateOpaqueToken(32);
      const tokenHash = hashOpaqueToken(rawToken, config.tokenPepper);
      const expiresAt = new Date(Date.now() + 30 * 60_000).toISOString();

      await db.query(
        `INSERT INTO account_recovery_requests (id, user_id, type, token_hash, ip_address, expires_at)
         VALUES ($1, $2, 'password_reset', $3, $4, $5)`,
        [generateId('rec'), target.user_id, tokenHash, ipAddress, expiresAt]
      );

      await recordSecurityEvent(db, {
        userId: target.user_id,
        eventType: 'password_reset_requested',
        severity: 'warning',
        ipAddress,
        userAgent: request.headers['user-agent'] || 'Unknown',
      });

      const origin = resolveRequestOrigin(request, config.issuerUrl);
      const resetUrl = `${origin}/recovery?token=${encodeURIComponent(rawToken)}`;
      await mailer.send({
        to: target.email,
        subject: 'Reset your Looma Auth password',
        template: 'password_reset',
        text: `Hello ${target.first_name},\n\nUse the link below to reset your Looma password (valid for 30 minutes):\n${resetUrl}`,
        actionUrl: resetUrl,
      });

      if (!config.isProduction) {
        devToken = rawToken;
      }
    }

    return reply.code(200).send({
      sent: true,
      message: 'If an account matches that email address, a password recovery link has been issued.',
      ...(devToken ? { devResetToken: devToken } : {}),
    });
  });

  app.post('/api/v1/auth/reset-password', async (request, reply) => {
    const body = (request.body || {}) as { token?: string; newPassword?: string };
    if (!body.token || !body.newPassword) {
      return reply.code(400).send({ error: 'validation_error', message: 'Reset token and new password are required.' });
    }

    const policies = await getIdentityPolicies(db);
    const strength = evaluatePasswordStrength(body.newPassword, policies.min_password_length);
    if (!strength.valid) {
      return reply.code(400).send({
        error: 'weak_password',
        message: strength.feedback[0] || 'Password does not meet requirements.',
        feedback: strength.feedback,
      });
    }

    const tokenHash = hashOpaqueToken(body.token, config.tokenPepper);
    const reqRes = await db.query<{ id: string; user_id: string; expires_at: string; consumed_at: string | null }>(
      `SELECT id, user_id, expires_at, consumed_at
       FROM account_recovery_requests
       WHERE token_hash = $1 AND type IN ('password_reset', 'firebase_migration')
       LIMIT 1`,
      [tokenHash]
    );

    const rec = reqRes.rows[0];
    if (!rec || rec.consumed_at || new Date(rec.expires_at).getTime() <= Date.now()) {
      return reply.code(400).send({
        error: 'invalid_or_expired_token',
        message: 'This recovery link is invalid or has expired.',
      });
    }

    const newHash = await hashPassword(body.newPassword);
    const ipAddress = getClientIp(request);

    await db.withTransaction(async (tx) => {
      await tx.query(
        `UPDATE credentials
         SET password_hash = $1, failed_attempts = 0, locked_until = NULL, password_changed_at = NOW(), updated_at = NOW()
         WHERE user_id = $2`,
        [newHash, rec.user_id]
      );
      await tx.query(
        `UPDATE users SET status = 'active', requires_password_migration = FALSE, updated_at = NOW() WHERE id = $1`,
        [rec.user_id]
      );
      await tx.query(`UPDATE account_recovery_requests SET consumed_at = NOW() WHERE id = $1`, [rec.id]);
      await tx.query(`UPDATE sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, [
        rec.user_id,
      ]);
      await recordSecurityEvent(tx, {
        userId: rec.user_id,
        eventType: 'password_reset_completed',
        severity: 'high',
        ipAddress,
        userAgent: request.headers['user-agent'] || 'Unknown',
      });
    });

    clearSessionCookie(request, reply);
    return reply.code(200).send({ reset: true, message: 'Password updated. All previous sessions were signed out.' });
  });

  app.post('/api/v1/auth/logout', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    await db.query(`UPDATE sessions SET revoked_at = NOW() WHERE id = $1`, [auth.sessionId]);
    await recordSecurityEvent(db, {
      userId: auth.user.id,
      eventType: 'session_signed_out',
      severity: 'info',
      ipAddress: getClientIp(request),
      userAgent: request.headers['user-agent'] || 'Unknown',
    });

    clearSessionCookie(request, reply);
    return reply.code(200).send({ signedOut: true });
  });

  async function buildSessionPayload(auth: NonNullable<Awaited<ReturnType<typeof resolveSession>>>) {
    const [mfaRes, pkRes, alertRes] = await Promise.all([
      db.query<{ count: string }>(
        `SELECT COUNT(*)::text AS count FROM mfa_methods WHERE user_id = $1 AND is_verified = TRUE`,
        [auth.user.id]
      ),
      db.query<{ count: string }>(`SELECT COUNT(*)::text AS count FROM passkeys WHERE user_id = $1`, [
        auth.user.id,
      ]),
      db.query<{ count: string }>(
        `SELECT COUNT(*)::text AS count FROM security_events WHERE user_id = $1 AND is_suspicious = TRUE AND acknowledged_at IS NULL`,
        [auth.user.id]
      ),
    ]);

    return {
      authenticated: true,
      sessionId: auth.sessionId,
      csrfToken: auth.csrfToken,
      mfaVerified: auth.mfaVerified,
      user: auth.user,
      securitySummary: {
        mfaEnabled: Number(mfaRes.rows[0]?.count || 0) > 0,
        passkeyCount: Number(pkRes.rows[0]?.count || 0),
        unacknowledgedAlerts: Number(alertRes.rows[0]?.count || 0),
      },
    };
  }

  app.get('/api/v1/auth/session', async (request, reply) => {
    const auth = await resolveSession(db, config, request);
    if (!auth) {
      return reply.code(200).send({
        authenticated: false,
        sessionId: null,
        csrfToken: null,
        user: null,
        securitySummary: null,
      });
    }
    return reply.code(200).send(await buildSessionPayload(auth));
  });

  app.get('/api/v1/auth/me', async (request, reply) => {
    const auth = await resolveSession(db, config, request);
    if (!auth) {
      return reply.code(401).send({ authenticated: false });
    }
    return reply.code(200).send(await buildSessionPayload(auth));
  });

  // Development transactional SMTP outbox viewer (disabled in production)
  app.get('/api/v1/dev/outbox', async (request, reply) => {
    if (config.isProduction) {
      return reply.code(404).send({ error: 'not_found' });
    }
    const emailFilter = ((request.query as { email?: string })?.email || '').trim().toLowerCase();
    const res = emailFilter
      ? await db.query(
          `SELECT id, recipient, subject, template, action_url, delivery_status, created_at
           FROM smtp_outbox
           WHERE LOWER(recipient) = $1
           ORDER BY created_at DESC LIMIT 20`,
          [emailFilter]
        )
      : await db.query(
          `SELECT id, recipient, subject, template, action_url, delivery_status, created_at
           FROM smtp_outbox
           ORDER BY created_at DESC LIMIT 20`
        );
    return { messages: res.rows };
  });
}
