import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { AppConfig } from '../config.ts';
import type { DatabaseClient } from '../db/client.ts';
import { SigningKeyService } from '../services/keys.ts';
import {
  generateClientId,
  generateClientSecret,
  generateId,
  hashPassword,
} from '../services/crypto.ts';
import { recordAuditLog, recordSecurityEvent } from '../services/audit.ts';
import { avatarUrlSchema } from '../services/avatar.ts';
import { DEVELOPER_CONSOLE_CLIENT_ID, isAdminRole } from '../services/roles.ts';
import { getClientIp, requireDeveloperOAuthSession } from '../services/sessions.ts';
import { SUPPORTED_SCOPES } from './oauth.ts';

export interface DeveloperRouteDeps {
  db: DatabaseClient;
  config: AppConfig;
  keys: SigningKeyService;
}

const redirectUriSchema = z
  .string()
  .trim()
  .url()
  .refine(
    (u) => {
      try {
        const parsed = new URL(u);
        if (parsed.hash) return false; // RFC 6749 §3.1.2 forbids fragment in redirect_uri
        return parsed.protocol === 'https:' || (parsed.protocol === 'http:' && parsed.hostname === 'localhost');
      } catch {
        return false;
      }
    },
    { message: 'Redirect URIs must use HTTPS (or http://localhost for local development) with no fragment.' }
  );

const optionalLogoUrlSchema = z
  .union([
    z.literal(''),
    z
      .string()
      .trim()
      .url()
      .refine((u) => u.startsWith('https://'), {
        message: 'Logo URL must use HTTPS.',
      }),
  ])
  .optional()
  .nullable();

const createClientSchema = z.object({
  name: z.string().trim().min(2).max(80),
  description: z.string().trim().max(280).optional(),
  homepageUrl: z
    .string()
    .trim()
    .url()
    .refine((u) => u.startsWith('https://') || u.startsWith('http://localhost'), {
      message: 'Homepage URL must use HTTPS or http://localhost.',
    }),
  logoUrl: optionalLogoUrlSchema,
  isConfidential: z.boolean().default(true),
  redirectUris: z.array(redirectUriSchema).min(1).max(10),
  allowedScopes: z
    .array(z.enum(SUPPORTED_SCOPES))
    .min(1)
    .default(['openid', 'profile', 'email']),
});

const updateClientSchema = z.object({
  name: z.string().trim().min(2).max(80).optional(),
  description: z.string().trim().max(280).optional(),
  homepageUrl: z
    .string()
    .trim()
    .url()
    .refine((u) => u.startsWith('https://') || u.startsWith('http://localhost'), {
      message: 'Homepage URL must use HTTPS or http://localhost.',
    })
    .optional(),
  logoUrl: optionalLogoUrlSchema,
  isConfidential: z.boolean().optional(),
  redirectUris: z.array(redirectUriSchema).min(1).max(10).optional(),
  allowedScopes: z.array(z.enum(SUPPORTED_SCOPES)).min(1).optional(),
});

const developerProfileSchema = z.object({
  displayName: z.string().trim().min(1).max(120),
  username: z
    .string()
    .trim()
    .min(3)
    .max(32)
    .regex(/^[a-zA-Z0-9._-]+$/, 'Username may only contain letters, numbers, dots, underscores, and hyphens.'),
  bio: z.string().trim().max(320).optional(),
  avatarUrl: avatarUrlSchema,
});

export async function registerDeveloperRoutes(
  app: FastifyInstance,
  deps: DeveloperRouteDeps
): Promise<void> {
  const { db, config, keys } = deps;

  // Verify the Developer Platform's independent OAuth 2.0 Bearer session
  app.get('/api/v1/developer/session', async (request, reply) => {
    const auth = await requireDeveloperOAuthSession(db, config, keys, request, reply, 'developer:read');
    if (!auth) return;
    return {
      authenticated: true,
      clientId: auth.clientId,
      scopes: auth.scopes,
      expiresAt: auth.expiresAt,
      isAdminOverride: auth.isAdminOverride,
      user: auth.user,
    };
  });

  // Update the developer's canonical Looma profile (display name, username, bio, uploaded local avatar)
  // Saved directly to the core users table so it is used everywhere (User Dashboard, Consent Screen, Developer Platform, OIDC)
  app.patch('/api/v1/developer/profile', async (request, reply) => {
    const auth = await requireDeveloperOAuthSession(db, config, keys, request, reply, 'developer:write');
    if (!auth) return;

    const parsed = developerProfileSchema.safeParse(request.body);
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

    const nextAvatar = parsed.data.avatarUrl === undefined ? auth.user.avatarUrl : (parsed.data.avatarUrl || null);
    const nextBio = parsed.data.bio ?? auth.user.bio ?? '';

    await db.withTransaction(async (tx) => {
      await tx.query(
        `UPDATE users SET display_name = $1, bio = $2, avatar_url = $3, updated_at = NOW() WHERE id = $4`,
        [parsed.data.displayName, nextBio, nextAvatar, auth.user.id]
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
    });

    await recordSecurityEvent(db, {
      userId: auth.user.id,
      eventType: 'profile_updated',
      severity: 'info',
      ipAddress: getClientIp(request),
      userAgent: request.headers['user-agent'] || 'Unknown',
    });

    return {
      updated: true,
      user: {
        ...auth.user,
        displayName: parsed.data.displayName,
        username: parsed.data.username,
        bio: nextBio,
        avatarUrl: nextAvatar,
      },
    };
  });

  app.get('/api/v1/developer/clients', async (request, reply) => {
    const auth = await requireDeveloperOAuthSession(db, config, keys, request, reply, 'developer:read');
    if (!auth) return;

    const isAdmin = isAdminRole(auth.user.role);
    const clientsRes = await db.query<{
      id: string;
      client_id: string;
      name: string;
      description: string;
      homepage_url: string;
      logo_url: string | null;
      client_type: string;
      is_confidential: boolean;
      allowed_scopes: string[];
      grant_types: string[];
      approval_status: string;
      owner_user_id: string | null;
      ecosystem_app_key: string | null;
      created_at: string;
      updated_at: string;
    }>(
      isAdmin
        ? `SELECT id, client_id, name, description, homepage_url, logo_url, client_type, is_confidential,
                  allowed_scopes, grant_types, approval_status, owner_user_id, ecosystem_app_key, created_at, updated_at
           FROM oauth_clients
           ORDER BY client_type DESC, created_at DESC`
        : `SELECT id, client_id, name, description, homepage_url, logo_url, client_type, is_confidential,
                  allowed_scopes, grant_types, approval_status, owner_user_id, ecosystem_app_key, created_at, updated_at
           FROM oauth_clients
           WHERE client_type = 'first_party' OR owner_user_id = $1
           ORDER BY client_type DESC, created_at DESC`,
      isAdmin ? [] : [auth.user.id]
    );

    const urisRes = await db.query<{ client_id: string; redirect_uri: string }>(
      `SELECT client_id, redirect_uri FROM oauth_redirect_uris ORDER BY created_at ASC`
    );
    const uriMap = new Map<string, string[]>();
    for (const row of urisRes.rows) {
      const list = uriMap.get(row.client_id) || [];
      list.push(row.redirect_uri);
      uriMap.set(row.client_id, list);
    }

    const grantsRes = await db.query<{ client_id: string; count: string }>(
      `SELECT client_id, COUNT(*)::text AS count FROM application_grants WHERE revoked_at IS NULL GROUP BY client_id`
    );
    const grantCountMap = new Map<string, number>();
    for (const row of grantsRes.rows) {
      grantCountMap.set(row.client_id, Number(row.count));
    }

    return {
      clients: clientsRes.rows.map((c) => ({
        ...c,
        redirectUris: uriMap.get(c.id) || [],
        activeGrants: grantCountMap.get(c.id) || 0,
        canManage: isAdmin || c.owner_user_id === auth.user.id,
        canDelete:
          c.client_type === 'third_party' &&
          c.client_id !== DEVELOPER_CONSOLE_CLIENT_ID &&
          (isAdmin || c.owner_user_id === auth.user.id),
      })),
      supportedScopes: SUPPORTED_SCOPES.filter((s) => !s.startsWith('developer:')),
    };
  });

  app.get('/api/v1/developer/clients/:id', async (request, reply) => {
    const auth = await requireDeveloperOAuthSession(db, config, keys, request, reply, 'developer:read');
    if (!auth) return;

    const { id } = request.params as { id: string };
    const isAdmin = isAdminRole(auth.user.role);
    const clientRes = await db.query<{
      id: string;
      client_id: string;
      name: string;
      description: string;
      homepage_url: string;
      logo_url: string | null;
      client_type: string;
      is_confidential: boolean;
      allowed_scopes: string[];
      grant_types: string[];
      approval_status: string;
      owner_user_id: string | null;
      ecosystem_app_key: string | null;
      created_at: string;
      updated_at: string;
    }>(
      `SELECT id, client_id, name, description, homepage_url, logo_url, client_type, is_confidential,
              allowed_scopes, grant_types, approval_status, owner_user_id, ecosystem_app_key, created_at, updated_at
       FROM oauth_clients
       WHERE id = $1
       LIMIT 1`,
      [id]
    );

    const row = clientRes.rows[0];
    if (!row) {
      return reply.code(404).send({ error: 'not_found', message: 'Application not found.' });
    }
    if (!isAdmin && row.owner_user_id !== auth.user.id && row.client_type !== 'first_party') {
      return reply.code(403).send({ error: 'forbidden', message: 'You do not have access to this application.' });
    }

    const [urisRes, grantsRes] = await Promise.all([
      db.query<{ redirect_uri: string }>(
        `SELECT redirect_uri FROM oauth_redirect_uris WHERE client_id = $1 ORDER BY created_at ASC`,
        [id]
      ),
      db.query<{ count: string }>(
        `SELECT COUNT(*)::text AS count FROM application_grants WHERE client_id = $1 AND revoked_at IS NULL`,
        [id]
      ),
    ]);

    return {
      client: {
        ...row,
        redirectUris: urisRes.rows.map((r) => r.redirect_uri),
        activeGrants: Number(grantsRes.rows[0]?.count || 0),
        canManage: isAdmin || row.owner_user_id === auth.user.id,
        canDelete:
          row.client_type === 'third_party' &&
          row.client_id !== DEVELOPER_CONSOLE_CLIENT_ID &&
          (isAdmin || row.owner_user_id === auth.user.id),
      },
    };
  });

  app.post('/api/v1/developer/clients', async (request, reply) => {
    const auth = await requireDeveloperOAuthSession(db, config, keys, request, reply, 'developer:write');
    if (!auth) return;

    const parsed = createClientSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        message: parsed.error.issues[0]?.message || 'Invalid application configuration.',
      });
    }

    const isAdmin = isAdminRole(auth.user.role);
    // Non-admin developers cannot grant internal developer:* platform scopes to third-party clients
    if (!isAdmin && parsed.data.allowedScopes.some((s) => s.startsWith('developer:'))) {
      return reply.code(403).send({
        error: 'forbidden_scope',
        message: 'Internal developer platform scopes are reserved for first-party Looma applications.',
      });
    }

    const rowId = generateId('cli');
    const clientId = generateClientId('lmc');
    const plainSecret = parsed.data.isConfidential ? generateClientSecret() : null;
    const secretHash = plainSecret ? await hashPassword(plainSecret) : null;
    // Third-party applications require Looma security review before live production authorization
    const approvalStatus = isAdmin ? 'approved' : 'pending_review';
    const ipAddress = getClientIp(request);

    const normalizedLogoUrl = parsed.data.logoUrl ? parsed.data.logoUrl.trim() : null;

    await db.withTransaction(async (tx) => {
      await tx.query(
        `INSERT INTO oauth_clients
           (id, client_id, client_secret_hash, name, description, homepage_url, logo_url, client_type, is_confidential, allowed_scopes, grant_types, approval_status, owner_user_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'third_party', $8, $9::jsonb, '["authorization_code","refresh_token"]'::jsonb, $10, $11)`,
        [
          rowId,
          clientId,
          secretHash,
          parsed.data.name,
          parsed.data.description || '',
          parsed.data.homepageUrl,
          normalizedLogoUrl,
          parsed.data.isConfidential,
          JSON.stringify(Array.from(new Set(parsed.data.allowedScopes))),
          approvalStatus,
          auth.user.id,
        ]
      );

      for (const uri of Array.from(new Set(parsed.data.redirectUris))) {
        await tx.query(
          `INSERT INTO oauth_redirect_uris (id, client_id, redirect_uri) VALUES ($1, $2, $3)`,
          [generateId('ruri'), rowId, uri]
        );
      }

      await recordSecurityEvent(tx, {
        userId: auth.user.id,
        clientId: rowId,
        eventType: 'oauth_client_registered',
        severity: 'info',
        ipAddress,
        userAgent: request.headers['user-agent'] || 'Unknown',
        metadata: { clientId, approvalStatus },
      });

      if (isAdmin) {
        await recordAuditLog(tx, {
          actorUserId: auth.user.id,
          actorRole: auth.user.role,
          action: 'oauth_client.create_approved',
          targetType: 'oauth_client',
          targetId: rowId,
          afterState: { clientId, name: parsed.data.name, approvalStatus },
          ipAddress,
        });
      }
    });

    return reply.code(201).send({
      id: rowId,
      clientId,
      clientSecret: plainSecret,
      approvalStatus,
      message:
        approvalStatus === 'pending_review'
          ? 'Application registered and queued for Looma security review before authorization.'
          : 'Application registered and approved.',
    });
  });

  app.patch('/api/v1/developer/clients/:id', async (request, reply) => {
    const auth = await requireDeveloperOAuthSession(db, config, keys, request, reply, 'developer:write');
    if (!auth) return;

    const { id } = request.params as { id: string };
    const isAdmin = isAdminRole(auth.user.role);
    const existingRes = await db.query<{ id: string; owner_user_id: string | null }>(
      `SELECT id, owner_user_id FROM oauth_clients WHERE id = $1 LIMIT 1`,
      [id]
    );
    const existing = existingRes.rows[0];
    if (!existing) return reply.code(404).send({ error: 'not_found', message: 'Application not found.' });
    if (!isAdmin && existing.owner_user_id !== auth.user.id) {
      return reply.code(403).send({ error: 'forbidden', message: 'You do not own this application.' });
    }

    const parsed = updateClientSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        message: parsed.error.issues[0]?.message || 'Invalid application update.',
      });
    }

    if (!isAdmin && parsed.data.allowedScopes?.some((s) => s.startsWith('developer:'))) {
      return reply.code(403).send({
        error: 'forbidden_scope',
        message: 'Internal developer platform scopes are reserved for first-party Looma applications.',
      });
    }

    let generatedSecret: string | null = null;

    await db.withTransaction(async (tx) => {
      const hasCoreUpdate =
        parsed.data.name !== undefined ||
        parsed.data.description !== undefined ||
        parsed.data.homepageUrl !== undefined ||
        parsed.data.logoUrl !== undefined ||
        parsed.data.isConfidential !== undefined ||
        parsed.data.allowedScopes !== undefined;

      if (hasCoreUpdate) {
        const cur = await tx.query<{
          name: string;
          description: string;
          homepage_url: string;
          logo_url: string | null;
          is_confidential: boolean;
          client_secret_hash: string | null;
          allowed_scopes: string[];
        }>(
          `SELECT name, description, homepage_url, logo_url, is_confidential, client_secret_hash, allowed_scopes
           FROM oauth_clients
           WHERE id = $1`,
          [id]
        );
        const row = cur.rows[0];
        const nextConfidential = parsed.data.isConfidential ?? row.is_confidential;
        let nextSecretHash = row.client_secret_hash;

        if (nextConfidential && !row.client_secret_hash) {
          generatedSecret = generateClientSecret();
          nextSecretHash = await hashPassword(generatedSecret);
        } else if (!nextConfidential) {
          nextSecretHash = null;
        }

        const nextLogoUrl =
          parsed.data.logoUrl === undefined
            ? row.logo_url
            : parsed.data.logoUrl
            ? parsed.data.logoUrl.trim()
            : null;

        await tx.query(
          `UPDATE oauth_clients
           SET name = $1,
               description = $2,
               homepage_url = $3,
               logo_url = $4,
               is_confidential = $5,
               client_secret_hash = $6,
               allowed_scopes = $7::jsonb,
               updated_at = NOW()
           WHERE id = $8`,
          [
            parsed.data.name ?? row.name,
            parsed.data.description ?? row.description,
            parsed.data.homepageUrl ?? row.homepage_url,
            nextLogoUrl,
            nextConfidential,
            nextSecretHash,
            JSON.stringify(Array.from(new Set(parsed.data.allowedScopes ?? row.allowed_scopes))),
            id,
          ]
        );
      }

      if (parsed.data.redirectUris) {
        await tx.query(`DELETE FROM oauth_redirect_uris WHERE client_id = $1`, [id]);
        for (const uri of Array.from(new Set(parsed.data.redirectUris))) {
          await tx.query(
            `INSERT INTO oauth_redirect_uris (id, client_id, redirect_uri) VALUES ($1, $2, $3)`,
            [generateId('ruri'), id, uri]
          );
        }
      }

      await recordSecurityEvent(tx, {
        userId: auth.user.id,
        clientId: id,
        eventType: 'oauth_client_updated',
        severity: 'info',
        ipAddress: getClientIp(request),
        userAgent: request.headers['user-agent'] || 'Unknown',
      });
    });

    return {
      updated: true,
      ...(generatedSecret ? { clientSecret: generatedSecret } : {}),
    };
  });

  app.delete('/api/v1/developer/clients/:id', async (request, reply) => {
    const auth = await requireDeveloperOAuthSession(db, config, keys, request, reply, 'developer:write');
    if (!auth) return;

    const { id } = request.params as { id: string };
    const isAdmin = isAdminRole(auth.user.role);
    const existingRes = await db.query<{
      id: string;
      client_id: string;
      name: string;
      client_type: string;
      owner_user_id: string | null;
    }>(
      `SELECT id, client_id, name, client_type, owner_user_id
       FROM oauth_clients
       WHERE id = $1
       LIMIT 1`,
      [id]
    );

    const existing = existingRes.rows[0];
    if (!existing) {
      return reply.code(404).send({ error: 'not_found', message: 'Application not found.' });
    }
    if (existing.client_type === 'first_party' || existing.client_id === DEVELOPER_CONSOLE_CLIENT_ID) {
      return reply.code(403).send({
        error: 'protected_client',
        message: 'First-party Looma applications cannot be deleted.',
      });
    }
    if (!isAdmin && existing.owner_user_id !== auth.user.id) {
      return reply.code(403).send({
        error: 'forbidden',
        message: 'You do not own this application.',
      });
    }

    const ipAddress = getClientIp(request);
    const userAgent = request.headers['user-agent'] || 'Unknown';

    await db.withTransaction(async (tx) => {
      await tx.query(`DELETE FROM oauth_clients WHERE id = $1`, [id]);

      await recordSecurityEvent(tx, {
        userId: auth.user.id,
        clientId: null,
        eventType: 'oauth_client_deleted',
        severity: 'warning',
        ipAddress,
        userAgent,
        metadata: { deletedClientId: existing.client_id, name: existing.name },
      });

      if (isAdmin) {
        await recordAuditLog(tx, {
          actorUserId: auth.user.id,
          actorRole: auth.user.role,
          action: 'oauth_client.delete',
          targetType: 'oauth_client',
          targetId: id,
          beforeState: { clientId: existing.client_id, name: existing.name },
          ipAddress,
        });
      }
    });

    return { deleted: true, id };
  });

  app.post('/api/v1/developer/clients/:id/rotate-secret', async (request, reply) => {
    const auth = await requireDeveloperOAuthSession(db, config, keys, request, reply, 'developer:write');
    if (!auth) return;

    const { id } = request.params as { id: string };
    const isAdmin = isAdminRole(auth.user.role);
    const existing = await db.query<{ id: string; owner_user_id: string | null; is_confidential: boolean }>(
      `SELECT id, owner_user_id, is_confidential FROM oauth_clients WHERE id = $1 LIMIT 1`,
      [id]
    );
    const row = existing.rows[0];
    if (!row) return reply.code(404).send({ error: 'not_found', message: 'Application not found.' });
    if (!isAdmin && row.owner_user_id !== auth.user.id) {
      return reply.code(403).send({ error: 'forbidden', message: 'You do not own this application.' });
    }
    if (!row.is_confidential) {
      return reply.code(400).send({ error: 'public_client', message: 'Public clients do not use client secrets.' });
    }

    const newSecret = generateClientSecret();
    const secretHash = await hashPassword(newSecret);
    await db.query(`UPDATE oauth_clients SET client_secret_hash = $1, updated_at = NOW() WHERE id = $2`, [
      secretHash,
      id,
    ]);

    await recordSecurityEvent(db, {
      userId: auth.user.id,
      clientId: id,
      eventType: 'oauth_client_secret_rotated',
      severity: 'high',
      ipAddress: getClientIp(request),
      userAgent: request.headers['user-agent'] || 'Unknown',
    });

    return { clientSecret: newSecret };
  });

  app.post('/api/v1/developer/clients/:id/revoke-access', async (request, reply) => {
    const auth = await requireDeveloperOAuthSession(db, config, keys, request, reply, 'developer:write');
    if (!auth) return;

    const { id } = request.params as { id: string };
    const isAdmin = isAdminRole(auth.user.role);
    const existing = await db.query<{ id: string; owner_user_id: string | null }>(
      `SELECT id, owner_user_id FROM oauth_clients WHERE id = $1 LIMIT 1`,
      [id]
    );
    const row = existing.rows[0];
    if (!row) return reply.code(404).send({ error: 'not_found', message: 'Application not found.' });
    if (!isAdmin && row.owner_user_id !== auth.user.id) {
      return reply.code(403).send({ error: 'forbidden', message: 'You do not own this application.' });
    }

    await db.withTransaction(async (tx) => {
      await tx.query(`UPDATE access_tokens SET revoked_at = NOW() WHERE client_id = $1 AND revoked_at IS NULL`, [id]);
      await tx.query(`UPDATE refresh_tokens SET revoked_at = NOW() WHERE client_id = $1 AND revoked_at IS NULL`, [id]);
      await tx.query(`UPDATE application_grants SET revoked_at = NOW() WHERE client_id = $1 AND revoked_at IS NULL`, [id]);
      await recordSecurityEvent(tx, {
        userId: auth.user.id,
        clientId: id,
        eventType: 'oauth_client_tokens_revoked',
        severity: 'warning',
        ipAddress: getClientIp(request),
        userAgent: request.headers['user-agent'] || 'Unknown',
      });
    });

    return { revoked: true };
  });

  app.get('/api/v1/developer/clients/:id/events', async (request, reply) => {
    const auth = await requireDeveloperOAuthSession(db, config, keys, request, reply, 'developer:read');
    if (!auth) return;

    const { id } = request.params as { id: string };
    const isAdmin = isAdminRole(auth.user.role);
    const existing = await db.query<{ id: string; owner_user_id: string | null; client_type: string }>(
      `SELECT id, owner_user_id, client_type FROM oauth_clients WHERE id = $1 LIMIT 1`,
      [id]
    );
    const row = existing.rows[0];
    if (!row) return reply.code(404).send({ error: 'not_found', message: 'Application not found.' });
    if (!isAdmin && row.owner_user_id !== auth.user.id && row.client_type !== 'first_party') {
      return reply.code(403).send({ error: 'forbidden', message: 'Not authorized to inspect this application.' });
    }

    const eventsRes = await db.query(
      `SELECT id, event_type, severity, ip_address, is_suspicious, metadata, created_at
       FROM security_events
       WHERE client_id = $1
       ORDER BY created_at DESC
       LIMIT 40`,
      [id]
    );

    return { events: eventsRes.rows };
  });

  // Aggregated authentication & client activity across all applications accessible to this developer
  app.get('/api/v1/developer/events', async (request, reply) => {
    const auth = await requireDeveloperOAuthSession(db, config, keys, request, reply, 'developer:read');
    if (!auth) return;

    const isAdmin = isAdminRole(auth.user.role);
    const eventsRes = await db.query<{
      id: string;
      event_type: string;
      severity: string;
      ip_address: string;
      is_suspicious: boolean;
      client_id: string | null;
      client_name: string | null;
      client_key: string | null;
      created_at: string;
    }>(
      isAdmin
        ? `SELECT se.id, se.event_type, se.severity, se.ip_address, se.is_suspicious,
                  se.client_id, oc.name AS client_name, oc.client_id AS client_key, se.created_at
           FROM security_events se
           LEFT JOIN oauth_clients oc ON oc.id = se.client_id
           WHERE se.client_id IS NOT NULL OR se.event_type = 'oauth_client_deleted'
           ORDER BY se.created_at DESC
           LIMIT 60`
        : `SELECT se.id, se.event_type, se.severity, se.ip_address, se.is_suspicious,
                  se.client_id, oc.name AS client_name, oc.client_id AS client_key, se.created_at
           FROM security_events se
           LEFT JOIN oauth_clients oc ON oc.id = se.client_id
           WHERE oc.owner_user_id = $1
              OR (se.user_id = $1 AND se.event_type IN ('oauth_client_registered', 'oauth_client_updated', 'oauth_client_deleted', 'oauth_client_secret_rotated', 'oauth_client_tokens_revoked'))
           ORDER BY se.created_at DESC
           LIMIT 60`,
      isAdmin ? [] : [auth.user.id]
    );

    return { events: eventsRes.rows };
  });
}
