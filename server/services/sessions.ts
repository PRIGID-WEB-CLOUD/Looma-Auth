import crypto from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { AppConfig } from '../config.ts';
import type { DatabaseClient } from '../db/client.ts';
import { generateId, generateOpaqueToken, hashOpaqueToken, timingSafeEqualStrings } from './crypto.ts';
import { getIdentityPolicies } from './policies.ts';
import { SigningKeyService } from './keys.ts';
import {
  type AppRole,
  DEVELOPER_CONSOLE_CLIENT_ID,
  canAccessAdminApp,
  canAccessDeveloperApp,
  canAccessUserApp,
  getRoleDisplayLabel,
  isAdminRole,
} from './roles.ts';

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
    role: AppRole;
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
    role: AppRole;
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

/**
 * Enforces User Account Center access: requires `user` role (or Administrator override).
 * Developer-only accounts are restricted to the Developer Platform.
 */
export async function requireUserAppSession(
  db: DatabaseClient,
  config: AppConfig,
  request: FastifyRequest,
  reply: FastifyReply
): Promise<AuthenticatedContext | null> {
  const auth = await requireAuthenticatedSession(db, config, request, reply);
  if (!auth) return null;
  if (!canAccessUserApp(auth.user.role)) {
    reply.code(403).send({
      error: 'role_forbidden',
      requiredRole: 'user',
      currentRole: auth.user.role,
      message: `This area requires a standard Looma User account.`,
    });
    return null;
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
  if (!canAccessAdminApp(auth.user.role)) {
    reply.code(403).send({
      error: 'forbidden',
      requiredRole: 'admin',
      currentRole: auth.user.role,
      message: 'Administrative privileges are required to access this resource.',
    });
    return null;
  }
  return auth;
}

export interface DeveloperOAuthContext {
  tokenId: string;
  clientId: string;
  scopes: string[];
  expiresAt: string;
  isAdminOverride: boolean;
  user: {
    id: string;
    loomaUid: string;
    firstName: string;
    lastName: string;
    displayName: string;
    bio: string;
    avatarUrl: string | null;
    username: string;
    email: string;
    emailVerified: boolean;
    role: AppRole;
    status: string;
  };
}

/**
 * Enforces independent Developer Platform authentication & RBAC.
 * Strictly requires an RS256 OAuth 2.0 Bearer access token issued to `looma_developer_console`
 * via the OAuth 2.0 + PKCE Consent Page — NEVER auto-authenticates from the Looma Auth session cookie.
 */
export async function requireDeveloperOAuthSession(
  db: DatabaseClient,
  config: AppConfig,
  keys: SigningKeyService,
  request: FastifyRequest,
  reply: FastifyReply,
  requiredScope: 'developer:read' | 'developer:write' = 'developer:read'
): Promise<DeveloperOAuthContext | null> {
  const authHeader = request.headers.authorization;
  if (typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
    reply.code(401).send({
      error: 'developer_auth_required',
      message: 'Sign in to Looma Developer Platform via OAuth 2.0 Consent to access developer APIs.',
    });
    return null;
  }

  const token = authHeader.slice(7).trim();
  if (!token || token.startsWith('lm_ses_')) {
    reply.code(401).send({
      error: 'developer_auth_required',
      message: 'A valid Developer Platform OAuth 2.0 access token is required.',
    });
    return null;
  }

  let payload: Record<string, unknown>;
  try {
    payload = (await keys.verifyJwt(token)) as Record<string, unknown>;
  } catch {
    reply.code(401).send({
      error: 'invalid_token',
      message: 'Developer access token is invalid or expired. Please authorize again via Looma Auth.',
    });
    return null;
  }

  if (payload.token_use !== 'access' || payload.client_id !== DEVELOPER_CONSOLE_CLIENT_ID) {
    reply.code(401).send({
      error: 'invalid_token',
      message: 'Access token was not issued for Looma Developer Platform.',
    });
    return null;
  }

  const tokenHash = hashOpaqueToken(token, config.tokenPepper);
  const tokenRes = await db.query<{
    id: string;
    user_id: string;
    scope: string;
    expires_at: string;
    revoked_at: string | null;
    oauth_client_id: string;
  }>(
    `SELECT at.id, at.user_id, at.scope, at.expires_at, at.revoked_at, oc.client_id AS oauth_client_id
     FROM access_tokens at
     INNER JOIN oauth_clients oc ON oc.id = at.client_id
     WHERE at.token_hash = $1
     LIMIT 1`,
    [tokenHash]
  );

  const tokenRow = tokenRes.rows[0];
  if (
    !tokenRow ||
    tokenRow.revoked_at ||
    tokenRow.oauth_client_id !== DEVELOPER_CONSOLE_CLIENT_ID ||
    new Date(tokenRow.expires_at).getTime() <= Date.now()
  ) {
    reply.code(401).send({
      error: 'token_revoked',
      message: 'Developer session token has expired or been revoked. Please authorize again.',
    });
    return null;
  }

  const scopes = tokenRow.scope.split(/\s+/).filter(Boolean);
  if (!scopes.includes(requiredScope)) {
    reply.code(403).send({
      error: 'insufficient_scope',
      requiredScope,
      message: `This action requires the "${requiredScope}" OAuth scope.`,
    });
    return null;
  }

  const userRes = await db.query<{
    id: string;
    looma_uid: string;
    first_name: string;
    last_name: string;
    display_name: string;
    bio: string;
    avatar_url: string | null;
    email_verified: boolean;
    role: AppRole;
    status: string;
    primary_email: string | null;
    current_username: string | null;
  }>(
    `SELECT u.id, u.looma_uid, u.first_name, u.last_name, u.display_name,
            u.bio, u.avatar_url, u.email_verified, u.role, u.status,
            (SELECT ue.email FROM user_emails ue WHERE ue.user_id = u.id AND ue.is_primary = TRUE LIMIT 1) AS primary_email,
            (SELECT un.username FROM usernames un WHERE un.user_id = u.id AND un.is_current = TRUE LIMIT 1) AS current_username
     FROM users u
     WHERE u.id = $1
     LIMIT 1`,
    [tokenRow.user_id]
  );

  const user = userRes.rows[0];
  if (!user || user.status !== 'active') {
    reply.code(401).send({
      error: 'account_inactive',
      message: 'Your Looma identity account is not active.',
    });
    return null;
  }

  if (!canAccessDeveloperApp(user.role)) {
    reply.code(403).send({
      error: 'role_forbidden',
      requiredRole: 'developer',
      currentRole: user.role,
      message: `Looma Developer Platform requires a Developer account.`,
    });
    return null;
  }

  return {
    tokenId: tokenRow.id,
    clientId: tokenRow.oauth_client_id,
    scopes,
    expiresAt: tokenRow.expires_at,
    isAdminOverride: isAdminRole(user.role),
    user: {
      id: user.id,
      loomaUid: user.looma_uid,
      firstName: user.first_name,
      lastName: user.last_name,
      displayName: user.display_name,
      bio: user.bio || '',
      avatarUrl: user.avatar_url,
      username: user.current_username || '',
      email: user.primary_email || '',
      emailVerified: user.email_verified,
      role: user.role,
      status: user.status,
    },
  };
}
