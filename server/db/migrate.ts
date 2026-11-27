import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AppConfig } from '../config.ts';
import type { DatabaseClient } from './client.ts';
import { generateClientSecret, generateId, hashPassword } from '../services/crypto.ts';
import { DEFAULT_POLICIES } from '../services/policies.ts';
import { SigningKeyService } from '../services/keys.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const ECOSYSTEM_CLIENTS = [
  {
    ecosystemKey: 'looma_social',
    clientId: 'looma_social_web',
    name: 'Looma Social',
    description: 'First-party social network, community feeds, and creator publishing platform.',
    homepageUrl: 'https://social.looma.app',
    allowedScopes: ['openid', 'profile', 'email', 'offline_access', 'social:read', 'social:write'],
    redirectUris: [
      'http://localhost:3000/developer/oauth-callback',
      'https://social.looma.app/auth/callback',
    ],
  },
  {
    ecosystemKey: 'looma_messenger',
    clientId: 'looma_messenger_client',
    name: 'Looma Messenger',
    description: 'End-to-end encrypted direct and group messaging across Looma devices.',
    homepageUrl: 'https://messenger.looma.app',
    allowedScopes: ['openid', 'profile', 'email', 'offline_access', 'messenger:sync'],
    redirectUris: [
      'http://localhost:3000/developer/oauth-callback',
      'https://messenger.looma.app/auth/callback',
    ],
  },
  {
    ecosystemKey: 'looma_ads',
    clientId: 'looma_ads_console',
    name: 'Looma Ads',
    description: 'First-party campaign management, advertiser wallets, and business identity SSO.',
    homepageUrl: 'https://ads.looma.app',
    allowedScopes: [
      'openid',
      'profile',
      'email',
      'offline_access',
      'business:read',
      'ads:campaigns',
    ],
    redirectUris: [
      'http://localhost:3000/developer/oauth-callback',
      'https://ads.looma.app/auth/callback',
    ],
  },
  {
    ecosystemKey: 'looma_commerce',
    clientId: 'looma_commerce_store',
    name: 'Looma Commerce',
    description: 'Merchant storefronts, orders, and buyer identity integration across Looma.',
    homepageUrl: 'https://commerce.looma.app',
    allowedScopes: [
      'openid',
      'profile',
      'email',
      'offline_access',
      'business:read',
      'commerce:orders',
    ],
    redirectUris: [
      'http://localhost:3000/developer/oauth-callback',
      'https://commerce.looma.app/auth/callback',
    ],
  },
];

export async function runMigrationsAndSeed(
  db: DatabaseClient,
  config: AppConfig
): Promise<void> {
  const migrationsDir = path.join(__dirname, 'migrations');
  const files = fs
    .readdirSync(migrationsDir)
    .filter((f) => f.endsWith('.sql'))
    .sort();

  await db.exec(
    `CREATE TABLE IF NOT EXISTS schema_migrations (
       version TEXT PRIMARY KEY,
       applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
     );`
  );

  for (const file of files) {
    const applied = await db.query<{ version: string }>(
      `SELECT version FROM schema_migrations WHERE version = $1`,
      [file]
    );
    if (applied.rows.length > 0) continue;

    const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
    await db.exec(sql);
    await db.query(`INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT DO NOTHING`, [
      file,
    ]);
  }

  // Seed default identity policies idempotently
  for (const [key, policy] of Object.entries(DEFAULT_POLICIES)) {
    await db.query(
      `INSERT INTO identity_policies (key, value, description)
       VALUES ($1, $2, $3)
       ON CONFLICT (key) DO NOTHING`,
      [key, policy.value, policy.description]
    );
  }

  // Ensure an active RS256 OIDC signing key exists
  const keyService = new SigningKeyService(config, db);
  await keyService.ensureActiveKey();

  // Seed official first-party Looma Ecosystem OAuth clients idempotently
  const callbackOrigins = Array.from(
    new Set([
      config.issuerUrl.replace(/\/+$/, ''),
      ...config.corsAllowedOrigins.map((origin) => origin.replace(/\/+$/, '')),
    ])
  ).filter(Boolean);
  for (const app of ECOSYSTEM_CLIENTS) {
    const existing = await db.query<{ id: string }>(
      `SELECT id FROM oauth_clients WHERE ecosystem_app_key = $1`,
      [app.ecosystemKey]
    );
    let clientRowId = existing.rows[0]?.id;
    if (!clientRowId) {
      clientRowId = generateId('cli');
      const secretHash = await hashPassword(generateClientSecret());
      await db.query(
        `INSERT INTO oauth_clients
           (id, client_id, client_secret_hash, name, description, homepage_url, client_type, is_confidential, allowed_scopes, grant_types, approval_status, ecosystem_app_key)
         VALUES ($1, $2, $3, $4, $5, $6, 'first_party', TRUE, $7::jsonb, '["authorization_code","refresh_token"]'::jsonb, 'approved', $8)`,
        [
          clientRowId,
          app.clientId,
          secretHash,
          app.name,
          app.description,
          app.homepageUrl,
          JSON.stringify(app.allowedScopes),
          app.ecosystemKey,
        ]
      );
    }

    const uris = Array.from(
      new Set([
        ...app.redirectUris,
        ...callbackOrigins.map((origin) => `${origin}/developer/oauth-callback`),
      ])
    );
    for (const uri of uris) {
      await db.query(
        `INSERT INTO oauth_redirect_uris (id, client_id, redirect_uri)
         VALUES ($1, $2, $3)
         ON CONFLICT (client_id, redirect_uri) DO NOTHING`,
        [generateId('ruri'), clientRowId, uri]
      );
    }
  }
}
