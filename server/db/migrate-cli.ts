import { loadConfig } from '../config.ts';
import { createDatabaseClient } from './client.ts';
import { runMigrationsAndSeed } from './migrate.ts';

async function main() {
  const config = loadConfig();
  const db = await createDatabaseClient(config);
  try {
    await runMigrationsAndSeed(db, config);
    console.log(`[migrate] PostgreSQL migrations & baseline seeds applied (${db.driver}).`);
  } finally {
    await db.close();
  }
}

main().catch((err) => {
  console.error('[migrate] Failed:', err);
  process.exit(1);
});
