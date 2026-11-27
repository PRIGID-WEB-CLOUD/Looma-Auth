import Redis from 'ioredis';
import type { AppConfig } from '../config.ts';

export interface EphemeralStore {
  backend: 'redis' | 'memory';
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ttlSeconds: number): Promise<void>;
  del(key: string): Promise<void>;
  incrementWindow(key: string, windowSeconds: number): Promise<{ count: number; ttl: number }>;
  close(): Promise<void>;
}

interface MemoryEntry {
  value: string;
  expiresAt: number;
}

export function createEphemeralStore(config: AppConfig): EphemeralStore {
  if (config.redisUrl && !config.isTest) {
    const redis = new Redis(config.redisUrl, {
      maxRetriesPerRequest: 2,
      lazyConnect: true,
    });
    redis.on('error', (err) => {
      console.error('[redis] connection error:', err.message);
    });

    return {
      backend: 'redis',
      async get(key) {
        return redis.get(`looma_auth:${key}`);
      },
      async set(key, value, ttlSeconds) {
        await redis.set(`looma_auth:${key}`, value, 'EX', Math.max(1, ttlSeconds));
      },
      async del(key) {
        await redis.del(`looma_auth:${key}`);
      },
      async incrementWindow(key, windowSeconds) {
        const fullKey = `looma_auth:rl:${key}`;
        const count = await redis.incr(fullKey);
        if (count === 1) {
          await redis.expire(fullKey, windowSeconds);
        }
        const ttl = await redis.ttl(fullKey);
        return { count, ttl: Math.max(0, ttl) };
      },
      async close() {
        await redis.quit();
      },
    };
  }

  const store = new Map<string, MemoryEntry>();
  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [k, v] of store.entries()) {
      if (v.expiresAt <= now) store.delete(k);
    }
  }, 60_000);
  cleanupTimer.unref();

  return {
    backend: 'memory',
    async get(key) {
      const entry = store.get(key);
      if (!entry) return null;
      if (entry.expiresAt <= Date.now()) {
        store.delete(key);
        return null;
      }
      return entry.value;
    },
    async set(key, value, ttlSeconds) {
      store.set(key, {
        value,
        expiresAt: Date.now() + ttlSeconds * 1000,
      });
    },
    async del(key) {
      store.delete(key);
    },
    async incrementWindow(key, windowSeconds) {
      const fullKey = `rl:${key}`;
      const now = Date.now();
      const existing = store.get(fullKey);
      if (!existing || existing.expiresAt <= now) {
        store.set(fullKey, { value: '1', expiresAt: now + windowSeconds * 1000 });
        return { count: 1, ttl: windowSeconds };
      }
      const nextCount = Number(existing.value) + 1;
      existing.value = String(nextCount);
      return { count: nextCount, ttl: Math.ceil((existing.expiresAt - now) / 1000) };
    },
    async close() {
      clearInterval(cleanupTimer);
      store.clear();
    },
  };
}
