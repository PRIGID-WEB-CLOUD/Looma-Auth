import fs from 'node:fs';
import path from 'node:path';
import { loadConfig } from '../server/config.ts';
import { createDatabaseClient } from '../server/db/client.ts';

const BACKUP_TABLES = [
  'users',
  'user_emails',
  'usernames',
  'oauth_clients',
  'oauth_redirect_uris',
  'application_grants',
  'consent_records',
  'identity_policies',
  'audit_logs',
  'security_events',
] as const;

async function runBackup() {
  const config = loadConfig();
  const db = await createDatabaseClient(config);
  try {
    const outDir = path.resolve(config.backupDir);
    fs.mkdirSync(outDir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const outFile = path.join(outDir, `looma-auth-snapshot-${stamp}.json`);

    const snapshot: Record<string, unknown> = {
      createdAt: new Date().toISOString(),
      driver: db.driver,
      note: 'Credential hashes and encrypted private key material are excluded from logical JSON exports; use pg_dump with KMS encryption for full DR backups.',
      tables: {} as Record<string, unknown[]>,
    };

    const tablesObj = snapshot.tables as Record<string, unknown[]>;
    for (const table of BACKUP_TABLES) {
      const res = await db.query(`SELECT * FROM ${table}`);
      tablesObj[table] = res.rows;
    }

    fs.writeFileSync(outFile, JSON.stringify(snapshot, null, 2), { mode: 0o600 });
    console.log(`[backup] Snapshot written to ${outFile}`);
  } finally {
    await db.close();
  }
}

runBackup().catch((err) => {
  console.error('[backup] Failed:', err);
  process.exit(1);
});
