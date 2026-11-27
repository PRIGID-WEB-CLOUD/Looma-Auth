import crypto from 'node:crypto';
import dotenv from 'dotenv';

dotenv.config();

const isProduction = process.env.NODE_ENV === 'production';

// Ephemeral fallback secrets for local development when env vars are unset.
// In production, always set ENCRYPTION_MASTER_KEY, COOKIE_SECRET, and TOKEN_PEPPER.
const fallbackMasterKey = crypto.randomBytes(32).toString('hex');
const fallbackCookieSecret = crypto.randomBytes(32).toString('hex');
const fallbackTokenPepper = crypto.randomBytes(32).toString('hex');

export interface AppConfig {
  nodeEnv: string;
  isProduction: boolean;
  isTest: boolean;
  port: number;
  issuerUrl: string;
  webauthnRpId: string;
  webauthnRpName: string;
  databaseUrl: string;
  pgHost: string;
  pgPort: number;
  pgUser: string;
  pgPassword: string;
  pgDatabase: string;
  pgliteDir: string;
  redisUrl: string;
  smtpHost: string;
  smtpPort: number;
  smtpSecure: boolean;
  smtpUser: string;
  smtpPass: string;
  smtpFrom: string;
  encryptionMasterKey: string;
  cookieSecret: string;
  tokenPepper: string;
  corsAllowedOrigins: string[];
  adminBootstrapSecret: string;
  backupDir: string;
}

export function loadConfig(overrides: Partial<AppConfig> = {}): AppConfig {
  const issuerUrl = (process.env.ISSUER_URL || 'http://localhost:3000').replace(/\/+$/, '');
  let derivedRpId = 'localhost';
  try {
    derivedRpId = new URL(issuerUrl).hostname;
  } catch {
    derivedRpId = 'localhost';
  }

  const rawCors = process.env.CORS_ALLOWED_ORIGINS || issuerUrl;
  const corsAllowedOrigins = rawCors
    .split(',')
    .map((origin) => origin.trim().replace(/\/+$/, ''))
    .filter(Boolean);

  return {
    nodeEnv: process.env.NODE_ENV || 'development',
    isProduction,
    isTest: process.env.NODE_ENV === 'test' || Boolean(process.env.LOOMA_TEST_MODE),
    port: Number(process.env.PORT_OVERRIDE || 3000),
    issuerUrl,
    webauthnRpId: process.env.WEBAUTHN_RP_ID || derivedRpId,
    webauthnRpName: process.env.WEBAUTHN_RP_NAME || 'Looma Auth',
    databaseUrl: process.env.DATABASE_URL || '',
    pgHost: process.env.PGHOST || '',
    pgPort: Number(process.env.PGPORT || 5432),
    pgUser: process.env.PGUSER || '',
    pgPassword: process.env.PGPASSWORD || '',
    pgDatabase: process.env.PGDATABASE || 'looma_auth',
    pgliteDir: process.env.PGLITE_DATA_DIR || './data/looma-auth-pg',
    redisUrl: process.env.REDIS_URL || '',
    smtpHost: process.env.SMTP_HOST || '',
    smtpPort: Number(process.env.SMTP_PORT || 587),
    smtpSecure: process.env.SMTP_SECURE === 'true',
    smtpUser: process.env.SMTP_USER || '',
    smtpPass: process.env.SMTP_PASS || '',
    smtpFrom: process.env.SMTP_FROM || 'Looma Auth <no-reply@auth.looma.local>',
    encryptionMasterKey: process.env.ENCRYPTION_MASTER_KEY || fallbackMasterKey,
    cookieSecret: process.env.COOKIE_SECRET || fallbackCookieSecret,
    tokenPepper: process.env.TOKEN_PEPPER || fallbackTokenPepper,
    corsAllowedOrigins,
    adminBootstrapSecret: process.env.ADMIN_BOOTSTRAP_SECRET || '',
    backupDir: process.env.BACKUP_DIR || './backups',
    ...overrides,
  };
}
