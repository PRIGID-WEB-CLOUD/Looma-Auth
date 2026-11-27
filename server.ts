import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fastifyMiddie from '@fastify/middie';
import fastifyStatic from '@fastify/static';
import { buildApp } from './server/app.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = 3000;

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';
  const built = await buildApp({ logger: { level: isProd ? 'info' : 'warn' } as unknown as boolean });
  const { app, closeAll } = built;

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    await app.register(fastifyMiddie);
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR !== 'true',
      },
      appType: 'custom',
    });

    app.use(vite.middlewares);

    app.setNotFoundHandler(async (request, reply) => {
      const url = request.raw.url || '/';
      if (
        url.startsWith('/api/') ||
        url.startsWith('/oauth/token') ||
        url.startsWith('/oauth/revoke') ||
        url.startsWith('/oauth/userinfo') ||
        url.startsWith('/.well-known/')
      ) {
        return reply.code(404).send({ error: 'not_found', message: 'Endpoint not found.' });
      }
      try {
        const rawHtml = fs.readFileSync(path.resolve(__dirname, 'index.html'), 'utf8');
        const transformed = await vite.transformIndexHtml(url, rawHtml);
        return reply.code(200).type('text/html; charset=utf-8').send(transformed);
      } catch (err) {
        vite.ssrFixStacktrace(err as Error);
        return reply.code(500).send({ error: 'render_error', message: 'Failed to serve UI.' });
      }
    });
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    await app.register(fastifyStatic, {
      root: distDir,
      prefix: '/',
      wildcard: false,
    });

    app.setNotFoundHandler(async (request, reply) => {
      const url = request.raw.url || '/';
      if (
        url.startsWith('/api/') ||
        url.startsWith('/oauth/token') ||
        url.startsWith('/oauth/revoke') ||
        url.startsWith('/oauth/userinfo') ||
        url.startsWith('/.well-known/')
      ) {
        return reply.code(404).send({ error: 'not_found', message: 'Endpoint not found.' });
      }
      return reply.code(200).type('text/html; charset=utf-8').send(
        fs.readFileSync(path.join(distDir, 'index.html'), 'utf8')
      );
    });
  }

  const shutdown = async () => {
    await closeAll();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  await app.listen({ port: PORT, host: '0.0.0.0' });
  console.log(`[looma-auth] Listening on http://0.0.0.0:${PORT} (${isProd ? 'production' : 'development'})`);
}

startServer().catch((err) => {
  console.error('[looma-auth] Fatal startup error:', err);
  process.exit(1);
});
