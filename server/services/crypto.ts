import crypto from 'node:crypto';
import { hash as argon2Hash, verify as argon2Verify } from '@node-rs/argon2';

const ARGON2ID_ALGORITHM = 2; // @node-rs/argon2 Algorithm.Argon2id

const BASE32_ALPHABET = 'abcdefghjkmnpqrstvwxyz23456789';

/**
 * Generates a permanent, globally unique, non-enumerable Looma UID.
 * Format: lm_<24 base32 chars> (120 bits of cryptographic entropy).
 */
export function generateLoomaUid(): string {
  const bytes = crypto.randomBytes(24);
  let out = 'lm_';
  for (let i = 0; i < 24; i++) {
    out += BASE32_ALPHABET[bytes[i] % BASE32_ALPHABET.length];
  }
  return out;
}

export function generateId(prefix?: string): string {
  const raw = crypto.randomUUID();
  return prefix ? `${prefix}_${raw.replace(/-/g, '')}` : raw;
}

export function generateOpaqueToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function generateClientId(prefix = 'lmc'): string {
  return `${prefix}_${crypto.randomBytes(16).toString('hex')}`;
}

export function generateClientSecret(): string {
  return `lms_${crypto.randomBytes(32).toString('base64url')}`;
}

/**
 * Hash password using Argon2id (OWASP recommended parameters).
 */
export async function hashPassword(password: string): Promise<string> {
  return argon2Hash(password, {
    algorithm: ARGON2ID_ALGORITHM,
    memoryCost: 19456, // 19 MiB
    timeCost: 2,
    parallelism: 1,
  });
}

export async function verifyPassword(hashValue: string, plainPassword: string): Promise<boolean> {
  try {
    return await argon2Verify(hashValue, plainPassword);
  } catch {
    return false;
  }
}

/**
 * Deterministic keyed HMAC-SHA256 hash for opaque tokens (sessions, auth codes, refresh tokens, reset tokens).
 */
export function hashOpaqueToken(token: string, pepper: string): string {
  return crypto.createHmac('sha256', pepper).update(token).digest('hex');
}

export function timingSafeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Derive a 32-byte AES-256-GCM key via HKDF-SHA256 from master secret and domain purpose.
 */
function deriveFieldKey(masterKey: string, purpose: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      Buffer.from(masterKey, 'utf8'),
      Buffer.from('looma-auth-hkdf-salt-v1', 'utf8'),
      Buffer.from(purpose, 'utf8'),
      32
    )
  );
}

/**
 * Encrypt sensitive data at rest using AES-256-GCM (TOTP secrets, private JWKs, recovery targets).
 */
export function encryptSecret(plaintext: string, masterKey: string, purpose: string): string {
  const key = deriveFieldKey(masterKey, purpose);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `v1.${iv.toString('base64url')}.${authTag.toString('base64url')}.${encrypted.toString('base64url')}`;
}

export function decryptSecret(ciphertext: string, masterKey: string, purpose: string): string {
  const parts = ciphertext.split('.');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Invalid encrypted secret format');
  }
  const key = deriveFieldKey(masterKey, purpose);
  const iv = Buffer.from(parts[1], 'base64url');
  const authTag = Buffer.from(parts[2], 'base64url');
  const data = Buffer.from(parts[3], 'base64url');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
}

/**
 * Verify OAuth 2.0 PKCE S256 challenge (RFC 7636).
 */
export function verifyPkceS256(codeVerifier: string, codeChallenge: string): boolean {
  if (!codeVerifier || codeVerifier.length < 43 || codeVerifier.length > 128) {
    return false;
  }
  const computed = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
  return timingSafeEqualStrings(computed, codeChallenge);
}

export function generateRecoveryCodes(count = 10): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    const raw = crypto.randomBytes(5).toString('hex').toUpperCase();
    codes.push(`${raw.slice(0, 5)}-${raw.slice(5, 10)}`);
  }
  return codes;
}

export function normalizeRecoveryCode(code: string): string {
  return code.replace(/[\s-]+/g, '').toUpperCase();
}

export function maskEmail(email: string): string {
  const [local, domain] = email.split('@');
  if (!local || !domain) return '***';
  const visible = local.slice(0, Math.min(2, local.length));
  return `${visible}***@${domain}`;
}

export function maskPhone(phone: string): string {
  const digits = phone.replace(/\D/g, '');
  if (digits.length < 4) return '***';
  return `***-***-${digits.slice(-4)}`;
}

export function evaluatePasswordStrength(password: string, minLength = 8): {
  valid: boolean;
  score: number;
  feedback: string[];
} {
  const feedback: string[] = [];
  let score = 0;

  if (password.length >= minLength) score += 2;
  else feedback.push(`Must be at least ${minLength} characters`);

  if (password.length >= 14) score += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 1;
  else feedback.push('Include both uppercase and lowercase letters');

  if (/\d/.test(password)) score += 1;
  else feedback.push('Include at least one number');

  if (/[^a-zA-Z0-9]/.test(password)) score += 1;
  else feedback.push('Include at least one special character');

  const commonWeak = ['password123', 'qwerty12345', 'letmein1234', 'admin123456', 'looma123456'];
  if (commonWeak.some((w) => password.toLowerCase().includes(w))) {
    score = Math.max(0, score - 3);
    feedback.push('Avoid common or predictable password patterns');
  }

  return {
    valid: password.length >= minLength && score >= 4,
    score: Math.min(5, score),
    feedback,
  };
}
