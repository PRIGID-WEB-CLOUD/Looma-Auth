import crypto from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { AppConfig } from '../config.ts';
import type { DatabaseClient } from '../db/client.ts';
import { generateId, generateOpaqueToken, hashOpaqueToken, timingSafeEqualStrings } from './crypto.ts';
import { getIdentityPolicies } from './policies.ts';

export const SESSION_COOKIE_NAME = 'looma_auth_sid';

export interface ParsedDevice {
  browser: string;
  os: string;
  deviceName: string;
  fingerprint: string;
}

export function parseUserAgent(uaRaw: string | undefined): ParsedDevice {
  const ua = uaRaw || 'Unknown Client';
  let browser = 'Unknown Browser';
  if (/Edg\//i.test(ua)) browser = 'Microsoft Edge';
  else if (/Firefox\//i.test(ua)) browser = 'Firefox';
  else if (/Chrome\//i.test(ua) && !/Chromium/i.test(ua)) browser = 'Chrome';
  else if (/Safari\//i.test(ua) && !/Chrome\//i.test(ua)) browser = 'Safari';
  else if (/HeadlessChrome|Playwright/i.test(ua)) browser = 'Chromium';
  else if (/curl|node|undici|light-my-request/i.test(ua)) browser = 'API Client';

  let os = 'Unknown OS';
  if (/iPhone|iPad|iOS/i.test(ua)) os = 'iOS';
  else if (/Android/i.test(ua)) os = 'Android';
  else if (/Mac OS X|Macintosh/i.test(ua)) os = 'macOS';
  else if (/Windows NT/i.test(ua)) os = 'Windows';
  else if (/Linux/i.test(ua)) os = 'Linux';

  const deviceName = `${browser} on ${os}`;
  const fingerprint = crypto
    .createHash('sha256')
    .update(`${browser}|${os}|${ua.slice(0, 120)}`)
    .digest('hex')
    .slice(0, 16);

  return { browser, os, deviceName, fingerprint };
}

export function getClientIp(request: FastifyRequest): string {
  const forwarded = request.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.length > 0) {
    return forwarded.split(',')[0].trim();
  }
  return request.ip || '127.0.0.1';
}

export function isRequestSecure(request: FastifyRequest): boolean {
  const proto = request.headers['x-forwarded-proto'];
  if (typeof proto === 'string') {
    return proto.split(',')[0].trim() === 'https';
  }
  return request.protocol === 'https';
}

export function setSessionCookie(
  request: FastifyRequest,
  reply: FastifyReply,
  rawToken: string,
  maxAgeSeconds: number
): void {
  const secure = isRequestSecure(request);
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}`,
    'Path=/',
    `Max-Age=${maxAgeSeconds}`,
    'HttpOnly',
  ];
  if (secure) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  reply.header('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(request: FastifyRequest, reply: FastifyReply): void {
  const secure = isRequestSecure(request);
  const parts = [
    `${SESSION_COOKIE_NAME}=`,
    'Path=/',
    'Max-Age=0',
    'HttpOnly',
  ];
  if (secure) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  reply.header('Set-Cookie', parts.join('; '));
}

export interface AuthenticatedContext {
  sessionId: string;
  csrfToken: string;
  mfaVerified: boolean;
  authMethod: 'cookie' | 'bearer';
  user: {
    id: string;
    loomaUid: string;
    firstName: string;
    lastName: string;
    displayName: string;
    username: string;
    email: string;
    emailVerified: boolean;
    role: 'member' | 'developer' | 'security_admin' | 'super_admin';
    status: string;
    accountType: 'personal' | 'business';
    businessName: string | null;
    avatarUrl: string | null;
    dateOfBirth: string | null;
    bio: string;
    createdAt: string;
    lastAuthAt: string | null;
  };
}

export async function createUserSession(
  db: DatabaseClient,
  config: AppConfig,
  params: {
    userId: string;
    ipAddress: string;
    userAgent: string;
    mfaVerified: boolean;
    isSuspicious: boolean;
  }
): Promise<{ sessionId: string; rawToken: string; csrfToken: string; ttlSeconds: number }> {
  const policies = await getIdentityPolicies(db);
  const ttlSeconds = policies.session_ttl_hours * 3600;
  const sessionId = generateId('ses');
  const rawToken = generateOpaqueToken(32);
  const tokenHash = hashOpaqueToken(rawToken, config.tokenPepper);
  const csrfToken = generateOpaqueToken(24);
  const expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString();
  const device = parseUserAgent(params.userAgent);

  await db.withTransaction(async (tx) => {
    await tx.query(
      `INSERT INTO sessions
         (id, session_token_hash, user_id, csrf_token, ip_address, user_agent, mfa_verified, is_suspicious, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        sessionId,
        tokenHash,
        params.userId,
        csrfToken,
        params.ipAddress,
        params.userAgent,
        params.mfaVerified,
        params.isSuspicious,
        expiresAt,
      ]
    );

    await tx.query(
      `INSERT INTO device_sessions
         (id, session_id, user_id, device_fingerprint, device_name, browser, os, ip_address, location_hint, is_trusted)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [
        generateId('dev'),
        sessionId,
        params.userId,
        device.fingerprint,
        device.deviceName,
        device.browser,
        device.os,
        params.ipAddress,
        params.ipAddress === '127.0.0.1' || params.ipAddress === '::1'
          ? 'Local Network'
          : `IP ${params.ipAddress}`,
        !params.isSuspicious,
      ]
    );

    await tx.query(`UPDATE users SET last_auth_at = NOW(), updated_at = NOW() WHERE id = $1`, [
      params.userId,
    ]);
  });

  return { sessionId, rawToken, csrfToken, ttlSeconds };
}

export async function resolveSession(
  db: DatabaseClient,
  config: AppConfig,
  request: FastifyRequest
): Promise<AuthenticatedContext | null> {
  let rawToken: string | undefined;
  let authMethod: 'cookie' | 'bearer' = 'cookie';

  const authHeader = request.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer lm_ses_')) {
    rawToken = authHeader.slice('Bearer lm_ses_'.length).trim();
    authMethod = 'bearer';
  } else if (request.cookies && request.cookies[SESSION_COOKIE_NAME]) {
    rawToken = request.cookies[SESSION_COOKIE_NAME];
    authMethod = 'cookie';
  }

  if (!rawToken) return null;

  const tokenHash = hashOpaqueToken(rawToken, config.tokenPepper);
  const res = await db.query<{
    session_id: string;
    csrf_token: string;
    mfa_verified: boolean;
    expires_at: string;
    revoked_at: string | null;
    user_id: string;
    looma_uid: string;
    first_name: string;
    last_name: string;
    display_name: string;
    bio: string;
    date_of_birth: string | null;
    avatar_url: string | null;
    status: string;
    role: 'member' | 'developer' | 'security_admin' | 'super_admin';
    account_type: 'personal' | 'business';
    business_name: string | null;
    email_verified: boolean;
    created_at: string;
    last_auth_at: string | null;
    primary_email: string | null;
    current_username: string | null;
  }>(
    `SELECT
       s.id AS session_id,
       s.csrf_token,
       s.mfa_verified,
       s.expires_at,
       s.revoked_at,
       u.id AS user_id,
       u.looma_uid,
       u.first_name,
       u.last_name,
       u.display_name,
       u.bio,
       u.date_of_birth::text AS date_of_birth,
       u.avatar_url,
       u.status,
       u.role,
       u.account_type,
       u.business_name,
       u.email_verified,
       u.created_at,
       u.last_auth_at,
       (SELECT ue.email FROM user_emails ue WHERE ue.user_id = u.id AND ue.is_primary = TRUE LIMIT 1) AS primary_email,
       (SELECT un.username FROM usernames un WHERE un.user_id = u.id AND un.is_current = TRUE LIMIT 1) AS current_username
     FROM sessions s
     INNER JOIN users u ON u.id = s.user_id
     WHERE s.session_token_hash = $1
     LIMIT 1`,
    [tokenHash]
  );

  const row = res.rows[0];
  if (!row) return null;
  if (row.revoked_at) return null;
  if (new Date(row.expires_at).getTime() <= Date.now()) return null;
  if (row.status === 'suspended' || row.status === 'deleted') return null;

  await db.query(`UPDATE sessions SET last_active_at = NOW() WHERE id = $1`, [row.session_id]);
  await db.query(`UPDATE device_sessions SET last_seen_at = NOW() WHERE session_id = $1`, [
    row.session_id,
  ]);

  return {
    sessionId: row.session_id,
    csrfToken: row.csrf_token,
    mfaVerified: row.mfa_verified,
    authMethod,
    user: {
      id: row.user_id,
      loomaUid: row.looma_uid,
      firstName: row.first_name,
      lastName: row.last_name,
      displayName: row.display_name,
      username: row.current_username || '',
      email: row.primary_email || '',
      emailVerified: row.email_verified,
      role: row.role,
      status: row.status,
      accountType: row.account_type,
      businessName: row.business_name,
      avatarUrl: row.avatar_url,
      dateOfBirth: row.date_of_birth,
      bio: row.bio,
      createdAt: row.created_at,
      lastAuthAt: row.last_auth_at,
    },
  };
}

/**
 * Enforces authentication and CSRF validation on mutating cookie-authenticated requests.
 */
export async function requireAuthenticatedSession(
  db: DatabaseClient,
  config: AppConfig,
  request: FastifyRequest,
  reply: FastifyReply
): Promise<AuthenticatedContext | null> {
  const auth = await resolveSession(db, config, request);
  if (!auth) {
    reply.code(401).send({ error: 'unauthorized', message: 'Authentication required.' });
    return null;
  }

  const isMutation = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method.toUpperCase());
  if (isMutation && auth.authMethod === 'cookie') {
    const csrfHeader = request.headers['x-csrf-token'];
    if (typeof csrfHeader !== 'string' || !timingSafeEqualStrings(csrfHeader, auth.csrfToken)) {
      reply.code(403).send({
        error: 'csrf_mismatch',
        message: 'Invalid or missing CSRF verification token.',
      });
      return null;
    }
  }

  return auth;
}

export async function requireAdminSession(
  db: DatabaseClient,
  config: AppConfig,
  request: FastifyRequest,
  reply: FastifyReply
): Promise<AuthenticatedContext | null> {
  const auth = await requireAuthenticatedSession(db, config, request, reply);
  if (!auth) return null;
  if (auth.user.role !== 'super_admin' && auth.user.role !== 'security_admin') {
    reply.code(403).send({
      error: 'forbidden',
      message: 'Administrative privileges are required to access this resource.',
    });
    return null;
  }
  return auth;
}
