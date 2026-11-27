import Fastify, { type FastifyInstance } from 'fastify';
import fastifyCookie from '@fastify/cookie';
import fastifyCors from '@fastify/cors';
import fastifyHelmet from '@fastify/helmet';
import fastifyFormbody from '@fastify/formbody';
import { loadConfig, type AppConfig } from './config.ts';
import { createDatabaseClient, type DatabaseClient } from './db/client.ts';
import { runMigrationsAndSeed } from './db/migrate.ts';
import { createEphemeralStore, type EphemeralStore } from './services/cache.ts';
import { MailerService } from './services/mailer.ts';
import { SigningKeyService } from './services/keys.ts';
import { registerAuthRoutes } from './routes/auth.ts';
import { registerAccountRoutes } from './routes/account.ts';
import { registerOAuthRoutes } from './routes/oauth.ts';
import { registerDeveloperRoutes } from './routes/developer.ts';
import { registerAdminRoutes } from './routes/admin.ts';

export interface BuiltApp {
  app: FastifyInstance;
  db: DatabaseClient;
  cache: EphemeralStore;
  config: AppConfig;
  keys: SigningKeyService;
  closeAll: () => Promise<void>;
}

export async function buildApp(options: {
  configOverrides?: Partial<AppConfig>;
  inMemoryDb?: boolean;
  logger?: boolean;
} = {}): Promise<BuiltApp> {
  const config = loadConfig(options.configOverrides);
  const db = await createDatabaseClient(config, { inMemory: options.inMemoryDb });
  await runMigrationsAndSeed(db, config);

  const cache = createEphemeralStore(config);
  const mailer = new MailerService(config, db);
  const keys = new SigningKeyService(config, db);

  const app = Fastify({
    logger: options.logger ?? !config.isTest,
    trustProxy: true,
    bodyLimit: 2 * 1024 * 1024, // 2 MiB
  });

  await app.register(fastifyCookie, {
    secret: config.cookieSecret,
  });

  await app.register(fastifyFormbody);

  // Strict CORS allowlist (never wildcard '*' on authenticated endpoints)
  await app.register(fastifyCors, {
    credentials: true,
    origin: (origin, cb) => {
      if (!origin) {
        cb(null, true);
        return;
      }
      const clean = origin.replace(/\/+$/, '');
      if (
        config.corsAllowedOrigins.includes(clean) ||
        clean.startsWith('http://localhost:') ||
        clean.startsWith('http://127.0.0.1:') ||
        clean.endsWith('.run.app')
      ) {
        cb(null, true);
        return;
      }
      cb(null, false);
    },
  });

  // Security headers (preserve iframe embedding compatibility for preview while setting strict defaults)
  await app.register(fastifyHelmet, {
    contentSecurityPolicy: false,
    frameguard: false,
    crossOriginResourcePolicy: { policy: 'same-origin' },
    hsts: config.isProduction ? { maxAge: 31536000, includeSubDomains: true } : false,
  });

  await registerAuthRoutes(app, { db, config, cache, mailer });
  await registerAccountRoutes(app, { db, config, cache, mailer });
  await registerOAuthRoutes(app, { db, config, keys });
  await registerDeveloperRoutes(app, { db, config, keys });
  await registerAdminRoutes(app, { db, config, keys, mailer });

  const closeAll = async () => {
    await app.close();
    await cache.close();
    await db.close();
  };

  return { app, db, cache, config, keys, closeAll };
}
