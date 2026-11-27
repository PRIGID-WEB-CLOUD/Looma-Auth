import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { AppConfig } from '../config.ts';
import type { DatabaseClient } from '../db/client.ts';
import {
  generateClientId,
  generateClientSecret,
  generateId,
  hashPassword,
} from '../services/crypto.ts';
import { recordAuditLog, recordSecurityEvent } from '../services/audit.ts';
import { getClientIp, requireAuthenticatedSession } from '../services/sessions.ts';
import { SUPPORTED_SCOPES } from './oauth.ts';

export interface DeveloperRouteDeps {
  db: DatabaseClient;
  config: AppConfig;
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
    .refine((u) => u.startsWith('https://') || u.startsWith('http://localhost'))
    .optional(),
  redirectUris: z.array(redirectUriSchema).min(1).max(10).optional(),
  allowedScopes: z.array(z.enum(SUPPORTED_SCOPES)).min(1).optional(),
});

export async function registerDeveloperRoutes(
  app: FastifyInstance,
  deps: DeveloperRouteDeps
): Promise<void> {
  const { db, config } = deps;

  app.get('/api/v1/developer/clients', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const isAdmin = auth.user.role === 'super_admin' || auth.user.role === 'security_admin';
    const clientsRes = await db.query<{
      id: string;
      client_id: string;
      name: string;
      description: string;
      homepage_url: string;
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
        ? `SELECT id, client_id, name, description, homepage_url, client_type, is_confidential,
                  allowed_scopes, grant_types, approval_status, owner_user_id, ecosystem_app_key, created_at, updated_at
           FROM oauth_clients
           ORDER BY client_type ASC, created_at DESC`
        : `SELECT id, client_id, name, description, homepage_url, client_type, is_confidential,
                  allowed_scopes, grant_types, approval_status, owner_user_id, ecosystem_app_key, created_at, updated_at
           FROM oauth_clients
           WHERE client_type = 'first_party' OR owner_user_id = $1
           ORDER BY client_type ASC, created_at DESC`,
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
      })),
      supportedScopes: [...SUPPORTED_SCOPES],
    };
  });

  app.post('/api/v1/developer/clients', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const parsed = createClientSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        message: parsed.error.issues[0]?.message || 'Invalid application configuration.',
      });
    }

    const isAdmin = auth.user.role === 'super_admin' || auth.user.role === 'security_admin';
    const rowId = generateId('cli');
    const clientId = generateClientId('lmc');
    const plainSecret = parsed.data.isConfidential ? generateClientSecret() : null;
    const secretHash = plainSecret ? await hashPassword(plainSecret) : null;
    // Third-party applications require Looma security review before live production authorization
    const approvalStatus = isAdmin ? 'approved' : 'pending_review';
    const ipAddress = getClientIp(request);

    await db.withTransaction(async (tx) => {
      await tx.query(
        `INSERT INTO oauth_clients
           (id, client_id, client_secret_hash, name, description, homepage_url, client_type, is_confidential, allowed_scopes, grant_types, approval_status, owner_user_id)
         VALUES ($1, $2, $3, $4, $5, $6, 'third_party', $7, $8::jsonb, '["authorization_code","refresh_token"]'::jsonb, $9, $10)`,
        [
          rowId,
          clientId,
          secretHash,
          parsed.data.name,
          parsed.data.description || '',
          parsed.data.homepageUrl,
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
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const { id } = request.params as { id: string };
    const isAdmin = auth.user.role === 'super_admin' || auth.user.role === 'security_admin';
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

    await db.withTransaction(async (tx) => {
      if (parsed.data.name || parsed.data.description !== undefined || parsed.data.homepageUrl || parsed.data.allowedScopes) {
        const cur = await tx.query<{
          name: string;
          description: string;
          homepage_url: string;
          allowed_scopes: string[];
        }>(`SELECT name, description, homepage_url, allowed_scopes FROM oauth_clients WHERE id = $1`, [id]);
        const row = cur.rows[0];
        await tx.query(
          `UPDATE oauth_clients
           SET name = $1, description = $2, homepage_url = $3, allowed_scopes = $4::jsonb, updated_at = NOW()
           WHERE id = $5`,
          [
            parsed.data.name ?? row.name,
            parsed.data.description ?? row.description,
            parsed.data.homepageUrl ?? row.homepage_url,
            JSON.stringify(parsed.data.allowedScopes ?? row.allowed_scopes),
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

    return { updated: true };
  });

  app.post('/api/v1/developer/clients/:id/rotate-secret', async (request, reply) => {
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const { id } = request.params as { id: string };
    const isAdmin = auth.user.role === 'super_admin' || auth.user.role === 'security_admin';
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
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const { id } = request.params as { id: string };
    const isAdmin = auth.user.role === 'super_admin' || auth.user.role === 'security_admin';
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
    const auth = await requireAuthenticatedSession(db, config, request, reply);
    if (!auth) return;

    const { id } = request.params as { id: string };
    const isAdmin = auth.user.role === 'super_admin' || auth.user.role === 'security_admin';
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
}
