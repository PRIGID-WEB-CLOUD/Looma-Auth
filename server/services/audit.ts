import crypto from 'node:crypto';
import type { DatabaseClient, DbExecutor } from '../db/client.ts';
import { generateId } from './crypto.ts';

export interface SecurityEventInput {
  userId?: string | null;
  clientId?: string | null;
  eventType: string;
  severity?: 'info' | 'warning' | 'high' | 'critical';
  ipAddress?: string;
  userAgent?: string;
  metadata?: Record<string, unknown>;
  isSuspicious?: boolean;
}

export async function recordSecurityEvent(
  db: DbExecutor,
  input: SecurityEventInput
): Promise<string> {
  const id = generateId('sevt');
  await db.query(
    `INSERT INTO security_events
       (id, user_id, client_id, event_type, severity, ip_address, user_agent, metadata, is_suspicious)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9)`,
    [
      id,
      input.userId ?? null,
      input.clientId ?? null,
      input.eventType,
      input.severity ?? 'info',
      input.ipAddress || '127.0.0.1',
      input.userAgent || 'Unknown',
      JSON.stringify(input.metadata || {}),
      Boolean(input.isSuspicious),
    ]
  );
  return id;
}

/**
 * Evaluates whether a sign-in comes from an unrecognized IP / device combination
 * for an existing account that already has prior authentication history.
 */
export async function detectSuspiciousSignIn(
  db: DatabaseClient,
  userId: string,
  ipAddress: string,
  userAgent: string
): Promise<{ isSuspicious: boolean; reasons: string[] }> {
  const history = await db.query<{ ip_address: string; user_agent: string }>(
    `SELECT ip_address, user_agent
     FROM security_events
     WHERE user_id = $1 AND event_type IN ('login_success', 'passkey_login_success')
     ORDER BY created_at DESC
     LIMIT 15`,
    [userId]
  );

  if (history.rows.length === 0) {
    return { isSuspicious: false, reasons: [] };
  }

  const reasons: string[] = [];
  const knownIp = history.rows.some((r) => r.ip_address === ipAddress);
  const knownAgent = history.rows.some((r) => r.user_agent === userAgent);

  if (!knownIp) reasons.push('New network address');
  if (!knownAgent) reasons.push('New browser or device signature');

  return {
    isSuspicious: reasons.length > 0 && !knownIp && !knownAgent,
    reasons,
  };
}

export interface AuditLogInput {
  actorUserId: string | null;
  actorRole: string;
  action: string;
  targetType: string;
  targetId: string;
  reason?: string;
  beforeState?: Record<string, unknown> | null;
  afterState?: Record<string, unknown> | null;
  ipAddress?: string;
}

function canonicalize(value: unknown): unknown {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(canonicalize);
  const obj = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(obj).sort()) {
    sorted[key] = canonicalize(obj[key]);
  }
  return sorted;
}

export function computeAuditHash(payload: {
  id: string;
  actorUserId: string | null;
  actorRole: string;
  action: string;
  targetType: string;
  targetId: string;
  reason: string;
  beforeState: unknown;
  afterState: unknown;
  ipAddress: string;
  previousHash: string;
}): string {
  const canonical = JSON.stringify(
    canonicalize({
      id: payload.id,
      actorUserId: payload.actorUserId,
      actorRole: payload.actorRole,
      action: payload.action,
      targetType: payload.targetType,
      targetId: payload.targetId,
      reason: payload.reason,
      beforeState: payload.beforeState ?? null,
      afterState: payload.afterState ?? null,
      ipAddress: payload.ipAddress,
      previousHash: payload.previousHash,
    })
  );
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

/**
 * Appends an immutable, tamper-evident hash-chained administrative audit record.
 */
export async function recordAuditLog(db: DbExecutor, input: AuditLogInput): Promise<string> {
  const prev = await db.query<{ record_hash: string }>(
    `SELECT record_hash FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT 1`
  );
  const previousHash = prev.rows[0]?.record_hash || 'GENESIS_LOOMA_AUTH_AUDIT_CHAIN_V1';
  const id = generateId('aud');
  const reason = input.reason || '';
  const ipAddress = input.ipAddress || '127.0.0.1';

  const recordHash = computeAuditHash({
    id,
    actorUserId: input.actorUserId,
    actorRole: input.actorRole,
    action: input.action,
    targetType: input.targetType,
    targetId: input.targetId,
    reason,
    beforeState: input.beforeState ?? null,
    afterState: input.afterState ?? null,
    ipAddress,
    previousHash,
  });

  await db.query(
    `INSERT INTO audit_logs
       (id, actor_user_id, actor_role, action, target_type, target_id, reason, before_state, after_state, ip_address, previous_hash, record_hash)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::jsonb, $10, $11, $12)`,
    [
      id,
      input.actorUserId,
      input.actorRole,
      input.action,
      input.targetType,
      input.targetId,
      reason,
      input.beforeState ? JSON.stringify(input.beforeState) : null,
      input.afterState ? JSON.stringify(input.afterState) : null,
      ipAddress,
      previousHash,
      recordHash,
    ]
  );

  return id;
}

export async function verifyAuditChain(
  db: DatabaseClient
): Promise<{ valid: boolean; totalRecords: number; brokenAtId: string | null }> {
  const res = await db.query<{
    id: string;
    actor_user_id: string | null;
    actor_role: string;
    action: string;
    target_type: string;
    target_id: string;
    reason: string;
    before_state: unknown;
    after_state: unknown;
    ip_address: string;
    previous_hash: string;
    record_hash: string;
  }>(
    `SELECT id, actor_user_id, actor_role, action, target_type, target_id, reason,
            before_state, after_state, ip_address, previous_hash, record_hash
     FROM audit_logs
     ORDER BY created_at ASC, id ASC`
  );

  let expectedPrev = 'GENESIS_LOOMA_AUTH_AUDIT_CHAIN_V1';
  for (const row of res.rows) {
    if (row.previous_hash !== expectedPrev) {
      return { valid: false, totalRecords: res.rows.length, brokenAtId: row.id };
    }
    const recomputed = computeAuditHash({
      id: row.id,
      actorUserId: row.actor_user_id,
      actorRole: row.actor_role,
      action: row.action,
      targetType: row.target_type,
      targetId: row.target_id,
      reason: row.reason,
      beforeState: row.before_state,
      afterState: row.after_state,
      ipAddress: row.ip_address,
      previousHash: row.previous_hash,
    });
    if (recomputed !== row.record_hash) {
      return { valid: false, totalRecords: res.rows.length, brokenAtId: row.id };
    }
    expectedPrev = row.record_hash;
  }

  return { valid: true, totalRecords: res.rows.length, brokenAtId: null };
}
