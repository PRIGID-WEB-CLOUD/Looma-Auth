import type { DatabaseClient } from '../db/client.ts';

export interface IdentityPolicies {
  max_login_attempts: number;
  lockout_minutes: number;
  min_password_length: number;
  access_token_ttl_sec: number;
  refresh_token_ttl_sec: number;
  session_ttl_hours: number;
  require_email_verification: boolean;
  mfa_enforcement: 'optional' | 'admins_only' | 'all_users';
}

export const DEFAULT_POLICIES: Record<keyof IdentityPolicies, { value: string; description: string }> = {
  max_login_attempts: {
    value: '5',
    description: 'Failed password attempts allowed before temporary account lockout',
  },
  lockout_minutes: {
    value: '15',
    description: 'Duration in minutes an account remains locked after excessive failed logins',
  },
  min_password_length: {
    value: '8',
    description: 'Minimum required password length for new and updated credentials (8 or more characters)',
  },
  access_token_ttl_sec: {
    value: '900',
    description: 'Short-lived OAuth 2.0 access token lifetime in seconds (default 15 minutes)',
  },
  refresh_token_ttl_sec: {
    value: '2592000',
    description: 'Rotating refresh token lifetime in seconds (default 30 days)',
  },
  session_ttl_hours: {
    value: '168',
    description: 'Browser session lifetime in hours (default 7 days)',
  },
  require_email_verification: {
    value: 'false',
    description: 'Require verified primary email before OAuth SSO authorization grants',
  },
  mfa_enforcement: {
    value: 'optional',
    description: 'Multi-factor authentication enforcement policy (optional, admins_only, all_users)',
  },
};

export async function getIdentityPolicies(db: DatabaseClient): Promise<IdentityPolicies> {
  const res = await db.query<{ key: string; value: string }>(
    `SELECT key, value FROM identity_policies`
  );
  const map = new Map<string, string>();
  for (const row of res.rows) {
    map.set(row.key, row.value);
  }

  const getNum = (key: keyof IdentityPolicies) => {
    const raw = map.get(key) ?? DEFAULT_POLICIES[key].value;
    const parsed = Number(raw);
    return Number.isFinite(parsed) ? parsed : Number(DEFAULT_POLICIES[key].value);
  };

  const mfaRaw = map.get('mfa_enforcement') ?? DEFAULT_POLICIES.mfa_enforcement.value;
  const mfaEnforcement: IdentityPolicies['mfa_enforcement'] =
    mfaRaw === 'admins_only' || mfaRaw === 'all_users' ? mfaRaw : 'optional';

  return {
    max_login_attempts: Math.max(3, Math.min(20, getNum('max_login_attempts'))),
    lockout_minutes: Math.max(1, Math.min(1440, getNum('lockout_minutes'))),
    min_password_length: Math.max(8, Math.min(64, getNum('min_password_length'))),
    access_token_ttl_sec: Math.max(60, Math.min(3600, getNum('access_token_ttl_sec'))),
    refresh_token_ttl_sec: Math.max(3600, Math.min(7776000, getNum('refresh_token_ttl_sec'))),
    session_ttl_hours: Math.max(1, Math.min(720, getNum('session_ttl_hours'))),
    require_email_verification: (map.get('require_email_verification') ?? 'false') === 'true',
    mfa_enforcement: mfaEnforcement,
  };
}
