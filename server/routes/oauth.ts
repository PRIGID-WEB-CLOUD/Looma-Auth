import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { AppConfig } from '../config.ts';
import type { DatabaseClient } from '../db/client.ts';
import { SigningKeyService } from '../services/keys.ts';
import { getIdentityPolicies } from '../services/policies.ts';
import {
  generateId,
  generateOpaqueToken,
  hashOpaqueToken,
  verifyPassword,
  verifyPkceS256,
} from '../services/crypto.ts';
import { recordSecurityEvent } from '../services/audit.ts';
import { getClientIp, requireAuthenticatedSession } from '../services/sessions.ts';

export interface OAuthRouteDeps {
  db: DatabaseClient;
  config: AppConfig;
  keys: SigningKeyService;
}

export const SUPPORTED_SCOPES = [
  'openid',
  'profile',
  'email',
  'offline_access',
  'business:read',
  'social:read',
  'social:write',
  'messenger:sync',
  'ads:campaigns',
  'commerce:orders',
] as const;

export const SCOPE_DESCRIPTIONS: Record<string, string> = {
  openid: 'Verify your permanent Looma identity identifier (Looma UID)',
  profile: 'Read your display name, username, and profile picture',
  email: 'Read your primary verified email address',
  offline_access: 'Maintain signed-in access using rotating refresh tokens',
  'business:read': 'Read your business account designation and organization name',
  'social:read': 'Read Looma Social profile and membership context',
  'social:write': 'Publish content and interact in Looma Social',
  'messenger:sync': 'Synchronize encrypted sessions in Looma Messenger',
  'ads:campaigns': 'Manage Looma Ads campaigns and advertiser permissions',
  'commerce:orders': 'Access Looma Commerce storefront and order permissions',
};

function getIssuerForRequest(
  request: { headers: Record<string, unknown>; protocol: string },
  config: AppConfig
): string {
  if (process.env.ISSUER_URL || config.isTest) return config.issuerUrl;
  const host = (request.headers['x-forwarded-host'] || request.headers.host) as string | undefined;
  const proto =
    (request.headers['x-forwarded-proto'] as string | undefined)?.split(',')[0]?.trim() ||
    request.protocol ||
    'http';
  if (!host || host === 'localhost:80') return config.issuerUrl;
  return `${proto}://${host}`;
}

interface OAuthClientRecord {
  id: string;
  client_id: string;
  client_secret_hash: string | null;
  name: string;
  description: string;
  homepage_url: string;
  client_type: 'first_party' | 'third_party';
  is_confidential: boolean;
  allowed_scopes: string[];
  grant_types: string[];
  approval_status: string;
  ecosystem_app_key: string | null;
}

async function validateAuthorizeParams(
  db: DatabaseClient,
  params: {
    client_id?: string;
    redirect_uri?: string;
    response_type?: string;
    scope?: string;
    state?: string;
    code_challenge?: string;
    code_challenge_method?: string;
    nonce?: string;
  }
): Promise<
  | { ok: false; status: number; error: string; description: string }
  | {
      ok: true;
      client: OAuthClientRecord;
      redirectUri: string;
      scopes: string[];
      state: string;
      codeChallenge: string;
      nonce: string | null;
    }
> {
  if (!params.client_id || !params.redirect_uri) {
    return {
      ok: false,
      status: 400,
      error: 'invalid_request',
      description: 'client_id and redirect_uri are required.',
    };
  }

  const clientRes = await db.query<OAuthClientRecord>(
    `SELECT id, client_id, client_secret_hash, name, description, homepage_url,
            client_type, is_confidential, allowed_scopes, grant_types, approval_status, ecosystem_app_key
     FROM oauth_clients
     WHERE client_id = $1
     LIMIT 1`,
    [params.client_id]
  );
  const client = clientRes.rows[0];
  if (!client) {
    return { ok: false, status: 400, error: 'invalid_client', description: 'Unknown OAuth client_id.' };
  }

  if (client.approval_status !== 'approved') {
    return {
      ok: false,
      status: 403,
      error: 'unauthorized_client',
      description:
        client.approval_status === 'pending_review'
          ? 'This third-party application is awaiting Looma security review and approval.'
          : 'This application has been suspended or revoked.',
    };
  }

  const uriRes = await db.query<{ redirect_uri: string }>(
    `SELECT redirect_uri FROM oauth_redirect_uris WHERE client_id = $1 AND redirect_uri = $2 LIMIT 1`,
    [client.id, params.redirect_uri]
  );
  if (uriRes.rows.length === 0) {
    return {
      ok: false,
      status: 400,
      error: 'invalid_redirect_uri',
      description: 'redirect_uri does not exactly match any registered URI for this client.',
    };
  }

  if (params.response_type !== 'code') {
    return {
      ok: false,
      status: 400,
      error: 'unsupported_response_type',
      description: 'Only Authorization Code Flow (response_type=code) is supported.',
    };
  }

  if (!params.code_challenge || params.code_challenge.length < 43) {
    return {
      ok: false,
      status: 400,
      error: 'invalid_request',
      description: 'PKCE code_challenge (S256) is required for all authorization requests.',
    };
  }
  const method = params.code_challenge_method || 'S256';
  if (method !== 'S256') {
    return {
      ok: false,
      status: 400,
      error: 'invalid_request',
      description: 'Only PKCE code_challenge_method=S256 is accepted.',
    };
  }

  const requestedScopes = (params.scope || 'openid profile email')
    .split(/\s+/)
    .map((s) => s.trim())
    .filter(Boolean);

  if (requestedScopes.length === 0) {
    return { ok: false, status: 400, error: 'invalid_scope', description: 'At least one scope must be requested.' };
  }

  const allowedSet = new Set(Array.isArray(client.allowed_scopes) ? client.allowed_scopes : []);
  for (const scope of requestedScopes) {
    if (!allowedSet.has(scope)) {
      return {
        ok: false,
        status: 400,
        error: 'invalid_scope',
        description: `Scope "${scope}" is not permitted for this application.`,
      };
    }
  }

  return {
    ok: true,
    client,
    redirectUri: params.redirect_uri,
    scopes: Array.from(new Set(requestedScopes)),
    state: params.state || '',
    codeChallenge: params.code_challenge,
    nonce: params.nonce || null,
  };
}

export async function registerOAuthRoutes(
  app: FastifyInstance,
  deps: OAuthRouteDeps
): Promise<void> {
  const { db, config, keys } = deps;

  // 1. OpenID Connect Discovery Document
  app.get('/.well-known/openid-configuration', async (request) => {
    const issuer = getIssuerForRequest(request, config);
    return {
      issuer,
      authorization_endpoint: `${issuer}/oauth/authorize`,
      token_endpoint: `${issuer}/oauth/token`,
      userinfo_endpoint: `${issuer}/oauth/userinfo`,
      revocation_endpoint: `${issuer}/oauth/revoke`,
      jwks_uri: `${issuer}/.well-known/jwks.json`,
      response_types_supported: ['code'],
      response_modes_supported: ['query'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
      code_challenge_methods_supported: ['S256'],
      scopes_supported: [...SUPPORTED_SCOPES],
      claims_supported: [
        'sub',
        'iss',
        'aud',
        'exp',
        'iat',
        'auth_time',
        'nonce',
        'name',
        'given_name',
        'family_name',
        'preferred_username',
        'picture',
        'email',
        'email_verified',
        'account_type',
        'business_name',
      ],
    };
  });

  // 2. Public JWKS Endpoint (NEVER exposes private key fields)
  app.get('/.well-known/jwks.json', async (_request, reply) => {
    reply.header('Cache-Control', 'public, max-age=300');
    return keys.getPublicJwks();
  });

  // 3. OAuth 2.0 Authorization Endpoint
  app.get('/oauth/authorize', async (request, reply) => {
    const q = request.query as Record<string, string | undefined>;
    const validation = await validateAuthorizeParams(db, q);
    if (!validation.ok) {
      return reply.code(validation.status).send({
        error: validation.error,
        error_description: validation.description,
      });
    }

    const search = new URLSearchParams();
    search.set('client_id', validation.client.client_id);
    search.set('redirect_uri', validation.redirectUri);
    search.set('response_type', 'code');
    search.set('scope', validation.scopes.join(' '));
    search.set('code_challenge', validation.codeChallenge);
    search.set('code_challenge_method', 'S256');
    if (validation.state) search.set('state', validation.state);
    if (validation.nonce) search.set('nonce', validation.nonce);

    return reply.redirect(`/oauth/consent?${search.toString()}`);
  });

  // 4. Consent Screen Context API
  app.get('/api/v1/oauth/authorize/context', async (request, reply) => {
    const q = request.query as Record<string, string | undefined>;
    const validation = await validateAuthorizeParams(db, q);
    if (!validation.ok) {
      return reply.code(validation.status).send({
        error: validation.error,
        message: validation.description,
      });
    }

    return {
      client: {
        id: validation.client.id,
        clientId: validation.client.client_id,
        name: validation.client.name,
        description: validation.client.description,
        homepageUrl: validation.client.homepage_url,
        clientType: validation.client.client_type,
        ecosystemAppKey: validation.client.ecosystem_app_key,
      },
      redirectUri: validation.redirectUri,
      scopes: validation.scopes.map((scope) => ({
        scope,
        description: SCOPE_DESCRIPTIONS[scope] || `Access ${scope}`,
      })),
      state: validation.state,
      codeChallenge: validation.codeChallenge,
      nonce: validation.nonce,
    };
  });

  // 5. Consent Decision API (issues single-use PKCE-bound Authorization Code)
  app.post('/api/v1/oauth/authorize/decision', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const schema = z.object({
      decision: z.enum(['approve', 'deny']),
      client_id: z.string().min(1),
      redirect_uri: z.string().url(),
      response_type: z.literal('code'),
      scope: z.string().min(1),
      state: z.string().optional(),
      code_challenge: z.string().min(43),
      code_challenge_method: z.literal('S256').default('S256'),
      nonce: z.string().optional().nullable(),
    });

    const parsed = schema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'invalid_request',
        message: parsed.error.issues[0]?.message || 'Invalid authorization decision payload.',
      });
    }

    const validation = await validateAuthorizeParams(db, {
      ...parsed.data,
      nonce: parsed.data.nonce || undefined,
    });
    if (!validation.ok) {
      return reply.code(validation.status).send({
        error: validation.error,
        message: validation.description,
      });
    }

    const policies = await getIdentityPolicies(db);
    if (policies.require_email_verification && !auth.user.emailVerified) {
      return reply.code(403).send({
        error: 'email_verification_required',
        message: 'Verify your primary email address before authorizing applications.',
      });
    }

    const ipAddress = getClientIp(request);
    const userAgent = request.headers['user-agent'] || 'Unknown';
    const targetUrl = new URL(validation.redirectUri);

    if (parsed.data.decision === 'deny') {
      await db.query(
        `INSERT INTO consent_records (id, user_id, client_id, scopes, action, ip_address, user_agent)
         VALUES ($1, $2, $3, $4::jsonb, 'denied', $5, $6)`,
        [
          generateId('cns'),
          auth.user.id,
          validation.client.id,
          JSON.stringify(validation.scopes),
          ipAddress,
          userAgent,
        ]
      );
      await recordSecurityEvent(db, {
        userId: auth.user.id,
        clientId: validation.client.id,
        eventType: 'oauth_consent_denied',
        severity: 'info',
        ipAddress,
        userAgent,
      });

      targetUrl.searchParams.set('error', 'access_denied');
      targetUrl.searchParams.set('error_description', 'User denied the authorization request.');
      if (validation.state) targetUrl.searchParams.set('state', validation.state);
      return { redirectUrl: targetUrl.toString(), approved: false };
    }

    const rawCode = generateOpaqueToken(32);
    const codeHash = hashOpaqueToken(rawCode, config.tokenPepper);
    const expiresAt = new Date(Date.now() + 180_000).toISOString(); // 3-minute auth code TTL

    await db.withTransaction(async (tx) => {
      await tx.query(
        `INSERT INTO authorization_codes
           (id, code_hash, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'S256', $8, $9)`,
        [
          generateId('ac'),
          codeHash,
          validation.client.id,
          auth.user.id,
          validation.redirectUri,
          validation.scopes.join(' '),
          validation.codeChallenge,
          validation.nonce,
          expiresAt,
        ]
      );

      await tx.query(
        `INSERT INTO application_grants
           (id, user_id, client_id, scopes, membership_role, business_context, granted_at, last_used_at, revoked_at)
         VALUES ($1, $2, $3, $4::jsonb, $5, $6, NOW(), NOW(), NULL)
         ON CONFLICT (user_id, client_id) DO UPDATE
           SET scopes = EXCLUDED.scopes,
               business_context = EXCLUDED.business_context,
               last_used_at = NOW(),
               revoked_at = NULL`,
        [
          generateId('grt'),
          auth.user.id,
          validation.client.id,
          JSON.stringify(validation.scopes),
          auth.user.role === 'super_admin' ? 'admin' : 'member',
          auth.user.accountType === 'business' ? auth.user.businessName : null,
        ]
      );

      await tx.query(
        `INSERT INTO consent_records (id, user_id, client_id, scopes, action, ip_address, user_agent)
         VALUES ($1, $2, $3, $4::jsonb, 'approved', $5, $6)`,
        [
          generateId('cns'),
          auth.user.id,
          validation.client.id,
          JSON.stringify(validation.scopes),
          ipAddress,
          userAgent,
        ]
      );

      await recordSecurityEvent(tx, {
        userId: auth.user.id,
        clientId: validation.client.id,
        eventType: 'oauth_authorization_code_issued',
        severity: 'info',
        ipAddress,
        userAgent,
        metadata: { scopes: validation.scopes },
      });
    });

    targetUrl.searchParams.set('code', rawCode);
    if (validation.state) targetUrl.searchParams.set('state', validation.state);

    return {
      approved: true,
      code: rawCode,
      state: validation.state,
      redirectUrl: targetUrl.toString(),
    };
  });

  // 6. OAuth 2.0 / OIDC Token Endpoint
  app.post('/oauth/token', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    reply.header('Pragma', 'no-cache');

    const body = (request.body || {}) as Record<string, string | undefined>;
    let clientId = body.client_id;
    let clientSecret = body.client_secret;

    const authHeader = request.headers.authorization;
    if (typeof authHeader === 'string' && authHeader.startsWith('Basic ')) {
      try {
        const decoded = Buffer.from(authHeader.slice(6), 'base64').toString('utf8');
        const idx = decoded.indexOf(':');
        if (idx > 0) {
          clientId = decodeURIComponent(decoded.slice(0, idx));
          clientSecret = decodeURIComponent(decoded.slice(idx + 1));
        }
      } catch {
        return reply.code(401).send({ error: 'invalid_client', error_description: 'Malformed Basic auth header.' });
      }
    }

    if (!clientId) {
      return reply.code(400).send({ error: 'invalid_client', error_description: 'client_id is required.' });
    }

    const clientRes = await db.query<OAuthClientRecord>(
      `SELECT id, client_id, client_secret_hash, name, client_type, is_confidential, allowed_scopes, approval_status
       FROM oauth_clients WHERE client_id = $1 LIMIT 1`,
      [clientId]
    );
    const client = clientRes.rows[0];
    if (!client || client.approval_status !== 'approved') {
      return reply.code(401).send({ error: 'invalid_client', error_description: 'Client not found or not approved.' });
    }

    // Authenticate confidential clients if client_secret was supplied or if client has no PKCE public exception
    if (client.is_confidential && clientSecret !== undefined) {
      if (!client.client_secret_hash || !(await verifyPassword(client.client_secret_hash, clientSecret))) {
        return reply.code(401).send({ error: 'invalid_client', error_description: 'Invalid client credentials.' });
      }
    } else if (client.is_confidential && body.grant_type === 'authorization_code' && !body.code_verifier) {
      return reply.code(401).send({ error: 'invalid_client', error_description: 'Client secret or PKCE verifier required.' });
    }

    const policies = await getIdentityPolicies(db);
    const issuer = getIssuerForRequest(request, config);
    const ipAddress = getClientIp(request);
    const userAgent = request.headers['user-agent'] || 'Unknown';

    const issueTokenSet = async (params: {
      userId: string;
      scope: string;
      nonce: string | null;
      authTime: Date;
      existingFamilyId?: string;
      parentRefreshTokenId?: string | null;
    }) => {
      const userRes = await db.query<{
        id: string;
        looma_uid: string;
        first_name: string;
        last_name: string;
        display_name: string;
        avatar_url: string | null;
        email_verified: boolean;
        account_type: string;
        business_name: string | null;
        status: string;
        primary_email: string | null;
        current_username: string | null;
      }>(
        `SELECT u.id, u.looma_uid, u.first_name, u.last_name, u.display_name, u.avatar_url,
                u.email_verified, u.account_type, u.business_name, u.status,
                (SELECT ue.email FROM user_emails ue WHERE ue.user_id = u.id AND ue.is_primary = TRUE LIMIT 1) AS primary_email,
                (SELECT un.username FROM usernames un WHERE un.user_id = u.id AND un.is_current = TRUE LIMIT 1) AS current_username
         FROM users u WHERE u.id = $1 LIMIT 1`,
        [params.userId]
      );
      const user = userRes.rows[0];
      if (!user || user.status !== 'active') {
        throw new Error('USER_INACTIVE');
      }

      const scopes = params.scope.split(/\s+/).filter(Boolean);
      const accessJti = generateId('at');
      const accessClaims: Record<string, unknown> = {
        scope: params.scope,
        client_id: client.client_id,
        token_use: 'access',
      };
      if (scopes.includes('business:read')) {
        accessClaims.account_type = user.account_type;
        if (user.business_name) accessClaims.business_name = user.business_name;
      }

      const { token: accessToken } = await keys.signJwt({
        subject: user.looma_uid,
        audience: [client.client_id, issuer],
        expiresInSeconds: policies.access_token_ttl_sec,
        jti: accessJti,
        issuer,
        claims: accessClaims,
      });

      const accessExpires = new Date(Date.now() + policies.access_token_ttl_sec * 1000).toISOString();
      await db.query(
        `INSERT INTO access_tokens (id, jti, token_hash, client_id, user_id, scope, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [
          generateId('atk'),
          accessJti,
          hashOpaqueToken(accessToken, config.tokenPepper),
          client.id,
          user.id,
          params.scope,
          accessExpires,
        ]
      );

      let idToken: string | undefined;
      if (scopes.includes('openid')) {
        const idClaims: Record<string, unknown> = {
          auth_time: Math.floor(params.authTime.getTime() / 1000),
          azp: client.client_id,
        };
        if (params.nonce) idClaims.nonce = params.nonce;
        if (scopes.includes('profile')) {
          idClaims.name = user.display_name;
          idClaims.given_name = user.first_name;
          idClaims.family_name = user.last_name;
          idClaims.preferred_username = user.current_username;
          if (user.avatar_url) idClaims.picture = user.avatar_url;
        }
        if (scopes.includes('email') && user.primary_email) {
          idClaims.email = user.primary_email;
          idClaims.email_verified = user.email_verified;
        }
        if (scopes.includes('business:read')) {
          idClaims.account_type = user.account_type;
          idClaims.business_name = user.business_name;
        }

        const signedId = await keys.signJwt({
          subject: user.looma_uid,
          audience: client.client_id,
          expiresInSeconds: policies.access_token_ttl_sec,
          issuer,
          claims: idClaims,
        });
        idToken = signedId.token;
      }

      let refreshToken: string | undefined;
      if (scopes.includes('offline_access') || params.existingFamilyId) {
        refreshToken = `lmr_${generateOpaqueToken(40)}`;
        const rtHash = hashOpaqueToken(refreshToken, config.tokenPepper);
        const familyId = params.existingFamilyId || generateId('rtf');
        const rtExpires = new Date(Date.now() + policies.refresh_token_ttl_sec * 1000).toISOString();
        await db.query(
          `INSERT INTO refresh_tokens (id, token_hash, family_id, parent_token_id, client_id, user_id, scope, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
          [
            generateId('rtk'),
            rtHash,
            familyId,
            params.parentRefreshTokenId || null,
            client.id,
            user.id,
            params.scope,
            rtExpires,
          ]
        );
      }

      await db.query(
        `UPDATE application_grants SET last_used_at = NOW() WHERE user_id = $1 AND client_id = $2`,
        [user.id, client.id]
      );

      return {
        token_type: 'Bearer',
        expires_in: policies.access_token_ttl_sec,
        access_token: accessToken,
        scope: params.scope,
        ...(idToken ? { id_token: idToken } : {}),
        ...(refreshToken ? { refresh_token: refreshToken } : {}),
      };
    };

    if (body.grant_type === 'authorization_code') {
      if (!body.code || !body.redirect_uri || !body.code_verifier) {
        return reply.code(400).send({
          error: 'invalid_request',
          error_description: 'code, redirect_uri, and PKCE code_verifier are required.',
        });
      }

      const codeHash = hashOpaqueToken(body.code, config.tokenPepper);
      const codeRes = await db.query<{
        id: string;
        client_id: string;
        user_id: string;
        redirect_uri: string;
        scope: string;
        code_challenge: string;
        nonce: string | null;
        auth_time: string;
        expires_at: string;
        consumed_at: string | null;
      }>(
        `SELECT id, client_id, user_id, redirect_uri, scope, code_challenge, nonce, auth_time, expires_at, consumed_at
         FROM authorization_codes WHERE code_hash = $1 LIMIT 1`,
        [codeHash]
      );

      const authCode = codeRes.rows[0];
      if (!authCode || authCode.client_id !== client.id) {
        return reply.code(400).send({ error: 'invalid_grant', error_description: 'Invalid authorization code.' });
      }

      if (authCode.consumed_at) {
        // RFC 6749 §4.1.2: Authorization code replay -> revoke active tokens for this user + client
        await db.query(
          `UPDATE access_tokens SET revoked_at = NOW() WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL`,
          [authCode.user_id, client.id]
        );
        await db.query(
          `UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL`,
          [authCode.user_id, client.id]
        );
        await recordSecurityEvent(db, {
          userId: authCode.user_id,
          clientId: client.id,
          eventType: 'oauth_auth_code_replay_detected',
          severity: 'critical',
          ipAddress,
          userAgent,
          isSuspicious: true,
        });
        return reply.code(400).send({
          error: 'invalid_grant',
          error_description: 'Authorization code has already been used. Associated tokens were revoked.',
        });
      }

      if (new Date(authCode.expires_at).getTime() <= Date.now()) {
        return reply.code(400).send({ error: 'invalid_grant', error_description: 'Authorization code has expired.' });
      }

      if (authCode.redirect_uri !== body.redirect_uri) {
        return reply.code(400).send({ error: 'invalid_grant', error_description: 'redirect_uri mismatch.' });
      }

      if (!verifyPkceS256(body.code_verifier, authCode.code_challenge)) {
        return reply.code(400).send({ error: 'invalid_grant', error_description: 'PKCE code_verifier verification failed.' });
      }

      const consumeRes = await db.query(
        `UPDATE authorization_codes SET consumed_at = NOW() WHERE id = $1 AND consumed_at IS NULL RETURNING id`,
        [authCode.id]
      );
      if (consumeRes.rows.length === 0) {
        return reply.code(400).send({ error: 'invalid_grant', error_description: 'Authorization code already consumed.' });
      }

      try {
        const tokenSet = await issueTokenSet({
          userId: authCode.user_id,
          scope: authCode.scope,
          nonce: authCode.nonce,
          authTime: new Date(authCode.auth_time),
        });

        await recordSecurityEvent(db, {
          userId: authCode.user_id,
          clientId: client.id,
          eventType: 'oauth_token_issued',
          severity: 'info',
          ipAddress,
          userAgent,
          metadata: { grantType: 'authorization_code', scope: authCode.scope },
        });

        return reply.code(200).send(tokenSet);
      } catch {
        return reply.code(400).send({ error: 'invalid_grant', error_description: 'User account is no longer active.' });
      }
    }

    if (body.grant_type === 'refresh_token') {
      if (!body.refresh_token) {
        return reply.code(400).send({ error: 'invalid_request', error_description: 'refresh_token is required.' });
      }

      const rtHash = hashOpaqueToken(body.refresh_token, config.tokenPepper);
      const rtRes = await db.query<{
        id: string;
        family_id: string;
        client_id: string;
        user_id: string;
        scope: string;
        expires_at: string;
        rotated_at: string | null;
        revoked_at: string | null;
      }>(
        `SELECT id, family_id, client_id, user_id, scope, expires_at, rotated_at, revoked_at
         FROM refresh_tokens WHERE token_hash = $1 LIMIT 1`,
        [rtHash]
      );

      const tokenRow = rtRes.rows[0];
      if (!tokenRow || tokenRow.client_id !== client.id) {
        return reply.code(400).send({ error: 'invalid_grant', error_description: 'Invalid refresh token.' });
      }

      // Refresh Token Reuse Detection!
      if (tokenRow.rotated_at || tokenRow.revoked_at) {
        await db.withTransaction(async (tx) => {
          await tx.query(
            `UPDATE refresh_tokens
             SET revoked_at = COALESCE(revoked_at, NOW()), reuse_detected_at = NOW()
             WHERE family_id = $1`,
            [tokenRow.family_id]
          );
          await tx.query(
            `UPDATE access_tokens SET revoked_at = NOW()
             WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL`,
            [tokenRow.user_id, client.id]
          );
          await recordSecurityEvent(tx, {
            userId: tokenRow.user_id,
            clientId: client.id,
            eventType: 'refresh_token_reuse_detected',
            severity: 'critical',
            ipAddress,
            userAgent,
            isSuspicious: true,
            metadata: { familyId: tokenRow.family_id },
          });
        });

        return reply.code(400).send({
          error: 'invalid_grant',
          error_description: 'Refresh token reuse detected. Entire token family has been revoked.',
        });
      }

      if (new Date(tokenRow.expires_at).getTime() <= Date.now()) {
        return reply.code(400).send({ error: 'invalid_grant', error_description: 'Refresh token has expired.' });
      }

      // Mark current refresh token as rotated atomically
      const rotated = await db.query(
        `UPDATE refresh_tokens SET rotated_at = NOW() WHERE id = $1 AND rotated_at IS NULL RETURNING id`,
        [tokenRow.id]
      );
      if (rotated.rows.length === 0) {
        return reply.code(400).send({ error: 'invalid_grant', error_description: 'Refresh token already rotated.' });
      }

      try {
        const tokenSet = await issueTokenSet({
          userId: tokenRow.user_id,
          scope: tokenRow.scope,
          nonce: null,
          authTime: new Date(),
          existingFamilyId: tokenRow.family_id,
          parentRefreshTokenId: tokenRow.id,
        });

        await recordSecurityEvent(db, {
          userId: tokenRow.user_id,
          clientId: client.id,
          eventType: 'oauth_refresh_token_rotated',
          severity: 'info',
          ipAddress,
          userAgent,
          metadata: { familyId: tokenRow.family_id },
        });

        return reply.code(200).send(tokenSet);
      } catch {
        return reply.code(400).send({ error: 'invalid_grant', error_description: 'User account is inactive.' });
      }
    }

    return reply.code(400).send({
      error: 'unsupported_grant_type',
      error_description: 'Supported grant types are authorization_code and refresh_token.',
    });
  });

  // 7. RFC 7009 Token Revocation Endpoint
  app.post('/oauth/revoke', async (request, reply) => {
    const body = (request.body || {}) as { token?: string };
    if (!body.token) {
      return reply.code(400).send({ error: 'invalid_request', error_description: 'token is required.' });
    }

    const tokenHash = hashOpaqueToken(body.token, config.tokenPepper);
    const rtRes = await db.query<{ family_id: string; user_id: string; client_id: string }>(
      `SELECT family_id, user_id, client_id FROM refresh_tokens WHERE token_hash = $1 LIMIT 1`,
      [tokenHash]
    );

    if (rtRes.rows.length > 0) {
      const rt = rtRes.rows[0];
      await db.query(
        `UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, NOW()) WHERE family_id = $1`,
        [rt.family_id]
      );
      await recordSecurityEvent(db, {
        userId: rt.user_id,
        clientId: rt.client_id,
        eventType: 'oauth_token_revoked',
        severity: 'info',
        ipAddress: getClientIp(request),
        userAgent: request.headers['user-agent'] || 'Unknown',
        metadata: { tokenType: 'refresh_token_family' },
      });
    } else {
      await db.query(
        `UPDATE access_tokens SET revoked_at = COALESCE(revoked_at, NOW()) WHERE token_hash = $1`,
        [tokenHash]
      );
    }

    return reply.code(200).send({ revoked: true });
  });

  // 8. OIDC UserInfo Endpoint
  app.get('/oauth/userinfo', async (request, reply) => {
    const authHeader = request.headers.authorization;
    if (typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
      return reply.code(401).send({ error: 'invalid_token', error_description: 'Bearer access token required.' });
    }

    const token = authHeader.slice(7).trim();
    try {
      const payload = await keys.verifyJwt(token);
      if (payload.token_use !== 'access' || typeof payload.sub !== 'string') {
        return reply.code(401).send({ error: 'invalid_token', error_description: 'Token is not a valid access token.' });
      }

      const tokenHash = hashOpaqueToken(token, config.tokenPepper);
      const tokenRow = await db.query<{ revoked_at: string | null; scope: string; user_id: string }>(
        `SELECT revoked_at, scope, user_id FROM access_tokens WHERE token_hash = $1 LIMIT 1`,
        [tokenHash]
      );
      if (!tokenRow.rows[0] || tokenRow.rows[0].revoked_at) {
        return reply.code(401).send({ error: 'invalid_token', error_description: 'Access token has been revoked.' });
      }

      const userRes = await db.query<{
        looma_uid: string;
        first_name: string;
        last_name: string;
        display_name: string;
        avatar_url: string | null;
        email_verified: boolean;
        account_type: string;
        business_name: string | null;
        primary_email: string | null;
        current_username: string | null;
      }>(
        `SELECT u.looma_uid, u.first_name, u.last_name, u.display_name, u.avatar_url,
                u.email_verified, u.account_type, u.business_name,
                (SELECT ue.email FROM user_emails ue WHERE ue.user_id = u.id AND ue.is_primary = TRUE LIMIT 1) AS primary_email,
                (SELECT un.username FROM usernames un WHERE un.user_id = u.id AND un.is_current = TRUE LIMIT 1) AS current_username
         FROM users u WHERE u.id = $1 AND u.status = 'active' LIMIT 1`,
        [tokenRow.rows[0].user_id]
      );
      const user = userRes.rows[0];
      if (!user) {
        return reply.code(401).send({ error: 'invalid_token', error_description: 'Subject account inactive.' });
      }

      const scopes = tokenRow.rows[0].scope.split(/\s+/);
      const claims: Record<string, unknown> = {
        sub: user.looma_uid,
      };
      if (scopes.includes('profile')) {
        claims.name = user.display_name;
        claims.given_name = user.first_name;
        claims.family_name = user.last_name;
        claims.preferred_username = user.current_username;
        if (user.avatar_url) claims.picture = user.avatar_url;
      }
      if (scopes.includes('email') && user.primary_email) {
        claims.email = user.primary_email;
        claims.email_verified = user.email_verified;
      }
      if (scopes.includes('business:read')) {
        claims.account_type = user.account_type;
        claims.business_name = user.business_name;
      }

      return reply.code(200).send(claims);
    } catch {
      return reply.code(401).send({ error: 'invalid_token', error_description: 'Access token signature or expiry invalid.' });
    }
  });
}
