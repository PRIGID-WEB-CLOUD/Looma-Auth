import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { AppConfig } from '../config.ts';
import type { DatabaseClient } from '../db/client.ts';
import type { MailerService } from '../services/mailer.ts';
import { SigningKeyService } from '../services/keys.ts';
import {
  generateId,
  generateLoomaUid,
  generateOpaqueToken,
  hashOpaqueToken,
  hashPassword,
} from '../services/crypto.ts';
import { recordAuditLog, recordSecurityEvent, verifyAuditChain } from '../services/audit.ts';
import { DEFAULT_POLICIES, getIdentityPolicies } from '../services/policies.ts';
import { APP_ROLES, DEVELOPER_CONSOLE_CLIENT_ID, canAccessDeveloperApp } from '../services/roles.ts';
import { getClientIp, requireAdminSession } from '../services/sessions.ts';

export interface AdminRouteDeps {
  db: DatabaseClient;
  config: AppConfig;
  keys: SigningKeyService;
  mailer: MailerService;
}

export async function registerAdminRoutes(
  app: FastifyInstance,
  deps: AdminRouteDeps
): Promise<void> {
  const { db, config, keys, mailer } = deps;

  app.get('/api/v1/admin/overview', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;

    const [users, sessions, clients, alerts, chain] = await Promise.all([
      db.query<{ total: string; active: string; suspended: string; migrated: string }>(
        `SELECT
           COUNT(*) FILTER (WHERE status != 'deleted')::text AS total,
           COUNT(*) FILTER (WHERE status = 'active')::text AS active,
           COUNT(*) FILTER (WHERE status = 'suspended')::text AS suspended,
           COUNT(*) FILTER (WHERE legacy_firebase_uid IS NOT NULL)::text AS migrated
         FROM users`
      ),
      db.query<{ active: string }>(
        `SELECT COUNT(*)::text AS active FROM sessions WHERE revoked_at IS NULL AND expires_at > NOW()`
      ),
      db.query<{ total: string; pending: string }>(
        `SELECT COUNT(*)::text AS total,
                COUNT(*) FILTER (WHERE approval_status = 'pending_review')::text AS pending
         FROM oauth_clients`
      ),
      db.query<{ suspicious: string }>(
        `SELECT COUNT(*)::text AS suspicious FROM security_events WHERE is_suspicious = TRUE AND acknowledged_at IS NULL`
      ),
      verifyAuditChain(db),
    ]);

    return {
      metrics: {
        totalUsers: Number(users.rows[0]?.total || 0),
        activeUsers: Number(users.rows[0]?.active || 0),
        suspendedUsers: Number(users.rows[0]?.suspended || 0),
        migratedUsers: Number(users.rows[0]?.migrated || 0),
        activeSessions: Number(sessions.rows[0]?.active || 0),
        totalClients: Number(clients.rows[0]?.total || 0),
        pendingClientReviews: Number(clients.rows[0]?.pending || 0),
        openSuspiciousAlerts: Number(alerts.rows[0]?.suspicious || 0),
      },
      auditChain: chain,
    };
  });

  // Search accounts — NEVER queries or returns passwords or password hashes!
  app.get('/api/v1/admin/users', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;

    const q = ((request.query as { q?: string })?.q || '').trim().toLowerCase();
    const status = ((request.query as { status?: string })?.status || '').trim();
    const roleFilter = ((request.query as { role?: string })?.role || '').trim();

    const params: unknown[] = [];
    const conditions: string[] = [`u.status != 'deleted'`];

    if (status && ['active', 'suspended', 'locked', 'migration_pending'].includes(status)) {
      params.push(status);
      conditions.push(`u.status = $${params.length}`);
    }

    if (roleFilter && (APP_ROLES as readonly string[]).includes(roleFilter)) {
      params.push(roleFilter);
      conditions.push(`u.role = $${params.length}`);
    }

    if (q) {
      params.push(`%${q}%`);
      const idx = params.length;
      conditions.push(
        `(LOWER(u.looma_uid) LIKE $${idx} OR LOWER(u.display_name) LIKE $${idx} OR LOWER(COALESCE(pe.email, '')) LIKE $${idx} OR LOWER(COALESCE(cu.username, '')) LIKE $${idx})`
      );
    }

    const res = await db.query(
      `SELECT
         u.id, u.looma_uid, u.first_name, u.last_name, u.display_name, u.avatar_url, u.status, u.role,
         u.account_type, u.business_name, u.email_verified, u.legacy_firebase_uid,
         u.created_at, u.last_auth_at,
         pe.email AS primary_email,
         cu.username AS current_username,
         (SELECT COUNT(*)::int FROM sessions s WHERE s.user_id = u.id AND s.revoked_at IS NULL AND s.expires_at > NOW()) AS active_sessions,
         (SELECT COUNT(*)::int FROM mfa_methods m WHERE m.user_id = u.id AND m.is_verified = TRUE) AS mfa_count
       FROM users u
       LEFT JOIN user_emails pe ON pe.user_id = u.id AND pe.is_primary = TRUE
       LEFT JOIN usernames cu ON cu.user_id = u.id AND cu.is_current = TRUE
       WHERE ${conditions.join(' AND ')}
       ORDER BY u.created_at DESC
       LIMIT 100`,
      params
    );

    return { users: res.rows };
  });

  // Inspect single user — strictly excludes credentials.password_hash
  app.get('/api/v1/admin/users/:id', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;
    const { id } = request.params as { id: string };

    const userRes = await db.query(
      `SELECT
         u.id, u.looma_uid, u.first_name, u.last_name, u.display_name, u.avatar_url, u.status, u.role,
         u.account_type, u.business_name, u.email_verified, u.legacy_firebase_uid,
         u.requires_password_migration, u.created_at, u.updated_at, u.last_auth_at,
         c.failed_attempts, c.locked_until, c.password_changed_at
       FROM users u
       LEFT JOIN credentials c ON c.user_id = u.id
       WHERE u.id = $1
       LIMIT 1`,
      [id]
    );
    if (userRes.rows.length === 0) {
      return reply.code(404).send({ error: 'not_found', message: 'User account not found.' });
    }

    const [emails, usernames, sessions, grants, events] = await Promise.all([
      db.query(
        `SELECT id, email, is_primary, is_verified, verified_at, created_at FROM user_emails WHERE user_id = $1`,
        [id]
      ),
      db.query(
        `SELECT id, username, is_current, created_at, released_at FROM usernames WHERE user_id = $1 ORDER BY created_at DESC`,
        [id]
      ),
      db.query(
        `SELECT s.id, s.ip_address, s.mfa_verified, s.is_suspicious, s.last_active_at, s.created_at,
                d.device_name, d.browser, d.os
         FROM sessions s LEFT JOIN device_sessions d ON d.session_id = s.id
         WHERE s.user_id = $1 AND s.revoked_at IS NULL AND s.expires_at > NOW()
         ORDER BY s.last_active_at DESC`,
        [id]
      ),
      db.query(
        `SELECT g.id, g.scopes, g.granted_at, g.last_used_at, c.name AS client_name, c.client_id
         FROM application_grants g INNER JOIN oauth_clients c ON c.id = g.client_id
         WHERE g.user_id = $1 AND g.revoked_at IS NULL`,
        [id]
      ),
      db.query(
        `SELECT id, event_type, severity, ip_address, is_suspicious, created_at
         FROM security_events WHERE user_id = $1 ORDER BY created_at DESC LIMIT 20`,
        [id]
      ),
    ]);

    return {
      user: userRes.rows[0],
      emails: emails.rows,
      usernames: usernames.rows,
      sessions: sessions.rows,
      grants: grants.rows,
      events: events.rows,
    };
  });

  app.patch('/api/v1/admin/users/:id/role', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;
    const { id } = request.params as { id: string };

    const schema = z.object({
      role: z.enum(APP_ROLES),
      reason: z.string().trim().max(240).optional(),
    });
    const parsed = schema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        message: 'Role must be one of: user, developer, admin, super_admin.',
      });
    }

    const beforeRes = await db.query<{ id: string; role: string; looma_uid: string }>(
      `SELECT id, role, looma_uid FROM users WHERE id = $1 LIMIT 1`,
      [id]
    );
    const target = beforeRes.rows[0];
    if (!target) {
      return reply.code(404).send({ error: 'not_found', message: 'User account not found.' });
    }

    if (id === auth.user.id && parsed.data.role !== auth.user.role) {
      return reply.code(400).send({
        error: 'cannot_change_own_role',
        message: 'Administrators cannot change their own role from the console.',
      });
    }

    if (
      (parsed.data.role === 'super_admin' || target.role === 'super_admin') &&
      auth.user.role !== 'super_admin'
    ) {
      return reply.code(403).send({
        error: 'super_admin_required',
        message: 'Only a Super Administrator can assign or modify Super Administrator roles.',
      });
    }

    const reason = (parsed.data.reason || `Role updated to ${parsed.data.role}`).slice(0, 240);
    const ipAddress = getClientIp(request);
    const userAgent = request.headers['user-agent'] || 'Unknown';

    await db.withTransaction(async (tx) => {
      await tx.query(`UPDATE users SET role = $1, updated_at = NOW() WHERE id = $2`, [
        parsed.data.role,
        id,
      ]);

      // If Developer Platform access is removed, immediately revoke Developer OAuth tokens & grant
      if (!canAccessDeveloperApp(parsed.data.role)) {
        const devClient = await tx.query<{ id: string }>(
          `SELECT id FROM oauth_clients WHERE client_id = $1 LIMIT 1`,
          [DEVELOPER_CONSOLE_CLIENT_ID]
        );
        const devClientId = devClient.rows[0]?.id;
        if (devClientId) {
          await tx.query(
            `UPDATE access_tokens SET revoked_at = NOW() WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL`,
            [id, devClientId]
          );
          await tx.query(
            `UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL`,
            [id, devClientId]
          );
          await tx.query(
            `UPDATE application_grants SET revoked_at = NOW() WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL`,
            [id, devClientId]
          );
        }
      }

      await recordSecurityEvent(tx, {
        userId: id,
        eventType: 'account_role_updated',
        severity: 'high',
        ipAddress,
        userAgent,
        metadata: { actorUserId: auth.user.id, fromRole: target.role, toRole: parsed.data.role, reason },
      });

      await recordAuditLog(tx, {
        actorUserId: auth.user.id,
        actorRole: auth.user.role,
        action: 'user.role_updated',
        targetType: 'user',
        targetId: id,
        reason,
        beforeState: { role: target.role },
        afterState: { role: parsed.data.role },
        ipAddress,
      });
    });

    return { updated: true, role: parsed.data.role };
  });

  app.post('/api/v1/admin/users/:id/suspend', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;
    const { id } = request.params as { id: string };
    const body = (request.body || {}) as { reason?: string };

    if (id === auth.user.id) {
      return reply.code(400).send({ error: 'cannot_suspend_self', message: 'You cannot suspend your own administrator account.' });
    }

    const before = await db.query<{ status: string; looma_uid: string }>(
      `SELECT status, looma_uid FROM users WHERE id = $1 LIMIT 1`,
      [id]
    );
    if (before.rows.length === 0) {
      return reply.code(404).send({ error: 'not_found', message: 'User not found.' });
    }

    const reason = (body.reason || 'Administrative suspension').trim().slice(0, 240);
    const ipAddress = getClientIp(request);

    await db.withTransaction(async (tx) => {
      await tx.query(`UPDATE users SET status = 'suspended', updated_at = NOW() WHERE id = $1`, [id]);
      await tx.query(`UPDATE sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, [id]);
      await tx.query(`UPDATE access_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, [id]);
      await tx.query(`UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, [id]);

      await recordSecurityEvent(tx, {
        userId: id,
        eventType: 'account_suspended_by_admin',
        severity: 'critical',
        ipAddress,
        userAgent: request.headers['user-agent'] || 'Unknown',
        metadata: { actorUserId: auth.user.id, reason },
      });

      await recordAuditLog(tx, {
        actorUserId: auth.user.id,
        actorRole: auth.user.role,
        action: 'user.suspend',
        targetType: 'user',
        targetId: id,
        reason,
        beforeState: { status: before.rows[0].status },
        afterState: { status: 'suspended' },
        ipAddress,
      });
    });

    return { suspended: true };
  });

  app.post('/api/v1/admin/users/:id/restore', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;
    const { id } = request.params as { id: string };
    const body = (request.body || {}) as { reason?: string };

    const before = await db.query<{ status: string }>(`SELECT status FROM users WHERE id = $1 LIMIT 1`, [id]);
    if (before.rows.length === 0) {
      return reply.code(404).send({ error: 'not_found', message: 'User not found.' });
    }

    const reason = (body.reason || 'Administrative restoration').trim().slice(0, 240);
    const ipAddress = getClientIp(request);

    await db.withTransaction(async (tx) => {
      await tx.query(`UPDATE users SET status = 'active', updated_at = NOW() WHERE id = $1`, [id]);
      await tx.query(`UPDATE credentials SET failed_attempts = 0, locked_until = NULL WHERE user_id = $1`, [id]);
      await recordSecurityEvent(tx, {
        userId: id,
        eventType: 'account_restored_by_admin',
        severity: 'warning',
        ipAddress,
        userAgent: request.headers['user-agent'] || 'Unknown',
        metadata: { actorUserId: auth.user.id, reason },
      });
      await recordAuditLog(tx, {
        actorUserId: auth.user.id,
        actorRole: auth.user.role,
        action: 'user.restore',
        targetType: 'user',
        targetId: id,
        reason,
        beforeState: { status: before.rows[0].status },
        afterState: { status: 'active' },
        ipAddress,
      });
    });

    return { restored: true };
  });

  app.post('/api/v1/admin/users/:id/revoke-sessions', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;
    const { id } = request.params as { id: string };
    const body = (request.body || {}) as { reason?: string };
    const reason = (body.reason || 'Security session revocation').trim().slice(0, 240);
    const ipAddress = getClientIp(request);

    const revoked = await db.query(
      `UPDATE sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL RETURNING id`,
      [id]
    );

    await recordSecurityEvent(db, {
      userId: id,
      eventType: 'sessions_revoked_by_admin',
      severity: 'high',
      ipAddress,
      userAgent: request.headers['user-agent'] || 'Unknown',
      metadata: { count: revoked.rows.length, reason },
    });

    await recordAuditLog(db, {
      actorUserId: auth.user.id,
      actorRole: auth.user.role,
      action: 'user.revoke_sessions',
      targetType: 'user',
      targetId: id,
      reason,
      afterState: { revokedSessions: revoked.rows.length },
      ipAddress,
    });

    return { revokedCount: revoked.rows.length };
  });

  app.get('/api/v1/admin/security-events', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;

    const severity = ((request.query as { severity?: string })?.severity || '').trim();
    const suspicious = (request.query as { suspicious?: string })?.suspicious === 'true';

    const conditions: string[] = ['1=1'];
    const params: unknown[] = [];

    if (severity && ['info', 'warning', 'high', 'critical'].includes(severity)) {
      params.push(severity);
      conditions.push(`se.severity = $${params.length}`);
    }
    if (suspicious) {
      conditions.push(`se.is_suspicious = TRUE`);
    }

    const res = await db.query(
      `SELECT
         se.id, se.user_id, se.client_id, se.event_type, se.severity,
         se.ip_address, se.user_agent, se.metadata, se.is_suspicious, se.acknowledged_at, se.created_at,
         u.looma_uid, u.display_name, c.name AS client_name
       FROM security_events se
       LEFT JOIN users u ON u.id = se.user_id
       LEFT JOIN oauth_clients c ON c.id = se.client_id
       WHERE ${conditions.join(' AND ')}
       ORDER BY se.created_at DESC
       LIMIT 100`,
      params
    );

    return { events: res.rows };
  });

  app.get('/api/v1/admin/clients', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;

    const clientsRes = await db.query(
      `SELECT
         c.id, c.client_id, c.name, c.description, c.homepage_url, c.client_type,
         c.is_confidential, c.allowed_scopes, c.approval_status, c.ecosystem_app_key, c.created_at,
         u.display_name AS owner_name, u.looma_uid AS owner_uid,
         (SELECT COUNT(*)::int FROM application_grants g WHERE g.client_id = c.id AND g.revoked_at IS NULL) AS active_grants
       FROM oauth_clients c
       LEFT JOIN users u ON u.id = c.owner_user_id
       ORDER BY CASE WHEN c.approval_status = 'pending_review' THEN 0 ELSE 1 END, c.created_at DESC`
    );

    return { clients: clientsRes.rows };
  });

  app.post('/api/v1/admin/clients/:id/status', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;
    const { id } = request.params as { id: string };

    const schema = z.object({
      status: z.enum(['approved', 'pending_review', 'suspended', 'revoked']),
      reason: z.string().trim().max(240).optional(),
    });
    const parsed = schema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'validation_error', message: 'Invalid approval status.' });
    }

    const cur = await db.query<{ approval_status: string; name: string }>(
      `SELECT approval_status, name FROM oauth_clients WHERE id = $1 LIMIT 1`,
      [id]
    );
    if (cur.rows.length === 0) {
      return reply.code(404).send({ error: 'not_found', message: 'OAuth client not found.' });
    }

    const ipAddress = getClientIp(request);
    await db.withTransaction(async (tx) => {
      await tx.query(`UPDATE oauth_clients SET approval_status = $1, updated_at = NOW() WHERE id = $2`, [
        parsed.data.status,
        id,
      ]);
      if (parsed.data.status === 'suspended' || parsed.data.status === 'revoked') {
        await tx.query(`UPDATE access_tokens SET revoked_at = NOW() WHERE client_id = $1 AND revoked_at IS NULL`, [id]);
        await tx.query(`UPDATE refresh_tokens SET revoked_at = NOW() WHERE client_id = $1 AND revoked_at IS NULL`, [id]);
      }

      await recordAuditLog(tx, {
        actorUserId: auth.user.id,
        actorRole: auth.user.role,
        action: `oauth_client.status_${parsed.data.status}`,
        targetType: 'oauth_client',
        targetId: id,
        reason: parsed.data.reason || `Client status updated to ${parsed.data.status}`,
        beforeState: { approval_status: cur.rows[0].approval_status },
        afterState: { approval_status: parsed.data.status },
        ipAddress,
      });
    });

    return { updated: true, status: parsed.data.status };
  });

  app.get('/api/v1/admin/grants', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;

    const res = await db.query(
      `SELECT
         g.id, g.scopes, g.membership_role, g.business_context, g.granted_at, g.last_used_at, g.revoked_at,
         u.looma_uid, u.display_name,
         c.name AS client_name, c.client_id, c.client_type
       FROM application_grants g
       INNER JOIN users u ON u.id = g.user_id
       INNER JOIN oauth_clients c ON c.id = g.client_id
       ORDER BY g.last_used_at DESC
       LIMIT 100`
    );

    return { grants: res.rows };
  });

  app.delete('/api/v1/admin/grants/:id', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;
    const { id } = request.params as { id: string };

    const gRes = await db.query<{ id: string; user_id: string; client_id: string }>(
      `SELECT id, user_id, client_id FROM application_grants WHERE id = $1 LIMIT 1`,
      [id]
    );
    const grant = gRes.rows[0];
    if (!grant) return reply.code(404).send({ error: 'not_found', message: 'Grant not found.' });

    const ipAddress = getClientIp(request);
    await db.withTransaction(async (tx) => {
      await tx.query(`UPDATE application_grants SET revoked_at = NOW() WHERE id = $1`, [id]);
      await tx.query(
        `UPDATE access_tokens SET revoked_at = NOW() WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL`,
        [grant.user_id, grant.client_id]
      );
      await tx.query(
        `UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL`,
        [grant.user_id, grant.client_id]
      );
      await recordAuditLog(tx, {
        actorUserId: auth.user.id,
        actorRole: auth.user.role,
        action: 'grant.revoke',
        targetType: 'application_grant',
        targetId: id,
        reason: 'Administrative grant revocation',
        ipAddress,
      });
    });

    return { revoked: true };
  });

  app.get('/api/v1/admin/policies', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;

    const rows = await db.query(
      `SELECT key, value, description, updated_at FROM identity_policies ORDER BY key ASC`
    );
    const parsed = await getIdentityPolicies(db);
    return { policies: rows.rows, effective: parsed };
  });

  app.patch('/api/v1/admin/policies', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;

    const schema = z.object({
      max_login_attempts: z.coerce.number().int().min(3).max(20).optional(),
      lockout_minutes: z.coerce.number().int().min(1).max(1440).optional(),
      min_password_length: z.coerce.number().int().min(8).max(64).optional(),
      access_token_ttl_sec: z.coerce.number().int().min(60).max(3600).optional(),
      refresh_token_ttl_sec: z.coerce.number().int().min(3600).max(7776000).optional(),
      session_ttl_hours: z.coerce.number().int().min(1).max(720).optional(),
      require_email_verification: z.boolean().optional(),
      mfa_enforcement: z.enum(['optional', 'admins_only', 'all_users']).optional(),
    });

    const parsed = schema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        message: parsed.error.issues[0]?.message || 'Invalid identity policy values.',
      });
    }

    const before = await getIdentityPolicies(db);
    const ipAddress = getClientIp(request);

    await db.withTransaction(async (tx) => {
      for (const [k, v] of Object.entries(parsed.data)) {
        if (v === undefined) continue;
        const meta = DEFAULT_POLICIES[k as keyof typeof DEFAULT_POLICIES];
        await tx.query(
          `INSERT INTO identity_policies (key, value, description, updated_by, updated_at)
           VALUES ($1, $2, $3, $4, NOW())
           ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
          [k, String(v), meta?.description || '', auth.user.id]
        );
      }
      await recordAuditLog(tx, {
        actorUserId: auth.user.id,
        actorRole: auth.user.role,
        action: 'identity_policies.update',
        targetType: 'identity_policies',
        targetId: 'global',
        beforeState: before as unknown as Record<string, unknown>,
        afterState: parsed.data as Record<string, unknown>,
        ipAddress,
      });
    });

    const effective = await getIdentityPolicies(db);
    return { updated: true, effective };
  });

  app.get('/api/v1/admin/audit-logs', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;

    const [logs, chain] = await Promise.all([
      db.query(
        `SELECT
           a.id, a.actor_user_id, a.actor_role, a.action, a.target_type, a.target_id,
           a.reason, a.before_state, a.after_state, a.ip_address, a.record_hash, a.created_at,
           u.display_name AS actor_name, u.looma_uid AS actor_uid
         FROM audit_logs a
         LEFT JOIN users u ON u.id = a.actor_user_id
         ORDER BY a.created_at DESC, a.id DESC
         LIMIT 100`
      ),
      verifyAuditChain(db),
    ]);

    return { logs: logs.rows, chain };
  });

  app.get('/api/v1/admin/signing-keys', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;
    const list = await keys.listKeysMetadata();
    return { keys: list };
  });

  app.post('/api/v1/admin/signing-keys/rotate', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;

    const result = await keys.rotateSigningKey();
    await recordAuditLog(db, {
      actorUserId: auth.user.id,
      actorRole: auth.user.role,
      action: 'signing_keys.rotate',
      targetType: 'signing_key',
      targetId: result.newKid,
      reason: 'Manual OIDC RS256 signing key rotation',
      afterState: result,
      ipAddress: getClientIp(request),
    });

    return { rotated: true, ...result };
  });

  // Legacy Firebase Account Migration Import (UID-preserving, non-destructive)
  app.post('/api/v1/admin/migration/import', async (request, reply) => {
    const auth = await requireAdminSession(db, config, request, reply);
    if (!auth) return;

    const schema = z.object({
      records: z
        .array(
          z.object({
            legacyUid: z.string().trim().min(4).max(128),
            email: z.string().trim().email(),
            firstName: z.string().trim().min(1).max(80),
            lastName: z.string().trim().min(1).max(80),
            username: z
              .string()
              .trim()
              .min(3)
              .max(32)
              .regex(/^[a-zA-Z0-9._-]+$/),
            emailVerified: z.boolean().default(true),
          })
        )
        .min(1)
        .max(50),
    });

    const parsed = schema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: 'validation_error',
        message: parsed.error.issues[0]?.message || 'Invalid migration batch payload.',
      });
    }

    const imported: Array<{ legacyUid: string; loomaUid: string; email: string; status: string }> = [];
    const skipped: Array<{ legacyUid: string; reason: string }> = [];
    const ipAddress = getClientIp(request);

    for (const item of parsed.data.records) {
      const normEmail = item.email.toLowerCase();
      const normUser = item.username.toLowerCase();

      const dup = await db.query(
        `SELECT id FROM users WHERE legacy_firebase_uid = $1 LIMIT 1`,
        [item.legacyUid]
      );
      if (dup.rows.length > 0) {
        skipped.push({ legacyUid: item.legacyUid, reason: 'Already migrated' });
        continue;
      }

      const dupEmail = await db.query(
        `SELECT id FROM user_emails WHERE normalized_email = $1 LIMIT 1`,
        [normEmail]
      );
      if (dupEmail.rows.length > 0) {
        skipped.push({ legacyUid: item.legacyUid, reason: 'Email already exists in Looma Auth' });
        continue;
      }

      const dupUsername = await db.query(
        `SELECT id FROM usernames WHERE normalized_username = $1 LIMIT 1`,
        [normUser]
      );
      const finalUsername =
        dupUsername.rows.length > 0 ? `${item.username}_${item.legacyUid.slice(0, 4)}` : item.username;

      const userId = generateId('usr');
      const loomaUid = generateLoomaUid();
      // Unusable placeholder Argon2id hash until user completes verified migration password setup
      const lockedHash = await hashPassword(generateOpaqueToken(32));
      const migrationToken = generateOpaqueToken(32);
      const migrationTokenHash = hashOpaqueToken(migrationToken, config.tokenPepper);
      const expiresAt = new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString();

      await db.withTransaction(async (tx) => {
        await tx.query(
          `INSERT INTO users
             (id, looma_uid, first_name, last_name, display_name, status, role, email_verified, legacy_firebase_uid, requires_password_migration)
           VALUES ($1, $2, $3, $4, $5, 'migration_pending', 'user', $6, $7, TRUE)`,
          [
            userId,
            loomaUid,
            item.firstName,
            item.lastName,
            `${item.firstName} ${item.lastName}`.trim(),
            item.emailVerified,
            item.legacyUid,
          ]
        );
        await tx.query(
          `INSERT INTO user_emails (id, user_id, email, normalized_email, is_primary, is_verified, verified_at)
           VALUES ($1, $2, $3, $4, TRUE, $5, CASE WHEN $5 THEN NOW() ELSE NULL END)`,
          [generateId('eml'), userId, item.email, normEmail, item.emailVerified]
        );
        await tx.query(
          `INSERT INTO usernames (id, user_id, username, normalized_username, is_current)
           VALUES ($1, $2, $3, $4, TRUE)`,
          [generateId('unm'), userId, finalUsername, finalUsername.toLowerCase()]
        );
        await tx.query(
          `INSERT INTO credentials (id, user_id, type, password_hash, hash_algorithm)
           VALUES ($1, $2, 'password', $3, 'argon2id')`,
          [generateId('crd'), userId, lockedHash]
        );
        await tx.query(
          `INSERT INTO account_recovery_requests (id, user_id, type, token_hash, ip_address, expires_at)
           VALUES ($1, $2, 'firebase_migration', $3, $4, $5)`,
          [generateId('rec'), userId, migrationTokenHash, ipAddress, expiresAt]
        );
      });

      const resetUrl = `${config.issuerUrl}/recovery?token=${encodeURIComponent(migrationToken)}`;
      await mailer.send({
        to: item.email,
        subject: 'Activate your independent Looma Auth credentials',
        template: 'migration_invite',
        text: `Your Looma account has been migrated with full identity continuity. Set your Looma Auth password here:\n${resetUrl}`,
        actionUrl: resetUrl,
      });

      imported.push({
        legacyUid: item.legacyUid,
        loomaUid,
        email: item.email,
        status: 'migration_pending',
      });
    }

    await recordAuditLog(db, {
      actorUserId: auth.user.id,
      actorRole: auth.user.role,
      action: 'migration.firebase_batch_import',
      targetType: 'migration',
      targetId: generateId('mig'),
      afterState: { importedCount: imported.length, skippedCount: skipped.length },
      ipAddress,
    });

    return reply.code(201).send({ imported, skipped });
  });
}
