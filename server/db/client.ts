import fs from 'node:fs';
import path from 'node:path';
import pg from 'pg';
import { PGlite } from '@electric-sql/pglite';
import type { AppConfig } from '../config.ts';

export interface QueryResult<T = Record<string, unknown>> {
  rows: T[];
  rowCount: number;
}

export interface DbExecutor {
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<QueryResult<T>>;
  exec(sql: string): Promise<void>;
}

export interface DatabaseClient extends DbExecutor {
  dialect: 'postgresql';
  driver: 'pg' | 'pglite';
  withTransaction<T>(fn: (tx: DbExecutor) => Promise<T>): Promise<T>;
  close(): Promise<void>;
}

export async function createDatabaseClient(
  config: AppConfig,
  options: { inMemory?: boolean } = {}
): Promise<DatabaseClient> {
  const useExternalPg = !options.inMemory && Boolean(config.databaseUrl || config.pgHost);

  if (useExternalPg) {
    const pool = config.databaseUrl
      ? new pg.Pool({
          connectionString: config.databaseUrl,
          max: 15,
          idleTimeoutMillis: 20_000,
          connectionTimeoutMillis: 15_000,
          keepAlive: true,
          keepAliveInitialDelayMillis: 10_000,
        })
      : new pg.Pool({
          host: config.pgHost,
          port: config.pgPort,
          user: config.pgUser,
          password: config.pgPassword,
          database: config.pgDatabase,
          max: 15,
          idleTimeoutMillis: 20_000,
          connectionTimeoutMillis: 15_000,
          keepAlive: true,
          keepAliveInitialDelayMillis: 10_000,
        });

    pool.on('error', (err) => {
      console.error('[db] Unexpected idle PostgreSQL pool error:', err.message);
    });

    return {
      dialect: 'postgresql',
      driver: 'pg',
      async query<T = Record<string, unknown>>(sql: string, params: unknown[] = []) {
        const res = await pool.query(sql, params);
        return { rows: res.rows as T[], rowCount: res.rowCount ?? res.rows.length };
      },
      async exec(sql: string) {
        await pool.query(sql);
      },
      async withTransaction<T>(fn: (tx: DbExecutor) => Promise<T>) {
        const client = await pool.connect();
        try {
          await client.query('BEGIN');
          const tx: DbExecutor = {
            async query<R = Record<string, unknown>>(sql: string, params: unknown[] = []) {
              const res = await client.query(sql, params);
              return { rows: res.rows as R[], rowCount: res.rowCount ?? res.rows.length };
            },
            async exec(sql: string) {
              await client.query(sql);
            },
          };
          const result = await fn(tx);
          await client.query('COMMIT');
          return result;
        } catch (err) {
          await client.query('ROLLBACK');
          throw err;
        } finally {
          client.release();
        }
      },
      async close() {
        await pool.end();
      },
    };
  }

  let dataDir: string | undefined;
  if (!options.inMemory) {
    const resolved = path.resolve(config.pgliteDir);
    fs.mkdirSync(resolved, { recursive: true });
    dataDir = resolved;
  }

  const pglite = dataDir ? new PGlite(dataDir) : new PGlite();
  await pglite.waitReady;

  return {
    dialect: 'postgresql',
    driver: 'pglite',
    async query<T = Record<string, unknown>>(sql: string, params: unknown[] = []) {
      const res = await pglite.query<T>(sql, params);
      return { rows: res.rows, rowCount: res.affectedRows ?? res.rows.length };
    },
    async exec(sql: string) {
      await pglite.exec(sql);
    },
    async withTransaction<T>(fn: (tx: DbExecutor) => Promise<T>) {
      return pglite.transaction(async (pgTx) => {
        const tx: DbExecutor = {
          async query<R = Record<string, unknown>>(sql: string, params: unknown[] = []) {
            const res = await pgTx.query<R>(sql, params);
            return { rows: res.rows, rowCount: res.affectedRows ?? res.rows.length };
          },
          async exec(sql: string) {
            await pgTx.exec(sql);
          },
        };
        return fn(tx);
      });
    },
    async close() {
      await pglite.close();
    },
  };
}
