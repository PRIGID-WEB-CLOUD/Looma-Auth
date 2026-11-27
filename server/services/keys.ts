import {
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  SignJWT,
  type JWK,
  type JWTPayload,
} from 'jose';
import type { AppConfig } from '../config.ts';
import type { DatabaseClient } from '../db/client.ts';
import { decryptSecret, encryptSecret, generateId } from './crypto.ts';

const PRIVATE_JWK_FIELDS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'] as const;

export function stripPrivateJwkFields(jwk: JWK): JWK {
  const clean: Record<string, unknown> = { ...jwk };
  for (const field of PRIVATE_JWK_FIELDS) {
    delete clean[field];
  }
  return clean as JWK;
}

export interface SigningKeyRow {
  kid: string;
  algorithm: string;
  public_jwk: JWK;
  private_jwk_encrypted: string;
  status: 'active' | 'retiring' | 'revoked';
  created_at: string;
  rotated_at: string | null;
}

export class SigningKeyService {
  private cachedActiveKey: { kid: string; privateKey: CryptoKey | Uint8Array } | null = null;

  constructor(
    private readonly config: AppConfig,
    private readonly db: DatabaseClient
  ) {}

  async ensureActiveKey(): Promise<string> {
    const existing = await this.db.query<{ kid: string }>(
      `SELECT kid FROM signing_keys WHERE status = 'active' ORDER BY created_at DESC LIMIT 1`
    );
    if (existing.rows.length > 0) {
      return existing.rows[0].kid;
    }
    const created = await this.generateAndStoreKey();
    return created.kid;
  }

  async generateAndStoreKey(): Promise<{ kid: string; publicJwk: JWK }> {
    const kid = generateId('lmk');
    const { publicKey, privateKey } = await generateKeyPair('RS256', {
      modulusLength: 2048,
      extractable: true,
    });
    const rawPublicJwk = await exportJWK(publicKey);
    const rawPrivateJwk = await exportJWK(privateKey);

    const publicJwk: JWK = {
      ...stripPrivateJwkFields(rawPublicJwk),
      kid,
      alg: 'RS256',
      use: 'sig',
    };
    const privateJwk: JWK = {
      ...rawPrivateJwk,
      kid,
      alg: 'RS256',
      use: 'sig',
    };

    const encryptedPrivate = encryptSecret(
      JSON.stringify(privateJwk),
      this.config.encryptionMasterKey,
      'signing-keys-jwk'
    );

    await this.db.query(
      `INSERT INTO signing_keys (kid, algorithm, public_jwk, private_jwk_encrypted, status)
       VALUES ($1, 'RS256', $2::jsonb, $3, 'active')`,
      [kid, JSON.stringify(publicJwk), encryptedPrivate]
    );

    this.cachedActiveKey = { kid, privateKey };
    return { kid, publicJwk };
  }

  async rotateSigningKey(): Promise<{ newKid: string; retiredKids: string[] }> {
    const current = await this.db.query<{ kid: string }>(
      `SELECT kid FROM signing_keys WHERE status = 'active'`
    );
    const retiredKids = current.rows.map((r) => r.kid);

    await this.db.query(
      `UPDATE signing_keys SET status = 'retiring', rotated_at = NOW() WHERE status = 'active'`
    );

    const { kid } = await this.generateAndStoreKey();
    return { newKid: kid, retiredKids };
  }

  async getPublicJwks(): Promise<{ keys: JWK[] }> {
    await this.ensureActiveKey();
    const res = await this.db.query<{ public_jwk: JWK }>(
      `SELECT public_jwk FROM signing_keys WHERE status IN ('active', 'retiring') ORDER BY created_at DESC`
    );
    return {
      keys: res.rows.map((row) => stripPrivateJwkFields(row.public_jwk)),
    };
  }

  async listKeysMetadata(): Promise<
    Array<{ kid: string; algorithm: string; status: string; created_at: string; rotated_at: string | null }>
  > {
    const res = await this.db.query<{
      kid: string;
      algorithm: string;
      status: string;
      created_at: string;
      rotated_at: string | null;
    }>(
      `SELECT kid, algorithm, status, created_at, rotated_at FROM signing_keys ORDER BY created_at DESC`
    );
    return res.rows;
  }

  private async getActiveSigner(): Promise<{ kid: string; privateKey: CryptoKey | Uint8Array }> {
    if (this.cachedActiveKey) {
      const check = await this.db.query<{ status: string }>(
        `SELECT status FROM signing_keys WHERE kid = $1`,
        [this.cachedActiveKey.kid]
      );
      if (check.rows[0]?.status === 'active') {
        return this.cachedActiveKey;
      }
      this.cachedActiveKey = null;
    }

    await this.ensureActiveKey();
    const res = await this.db.query<SigningKeyRow>(
      `SELECT kid, algorithm, public_jwk, private_jwk_encrypted, status
       FROM signing_keys WHERE status = 'active' ORDER BY created_at DESC LIMIT 1`
    );
    const row = res.rows[0];
    if (!row) {
      throw new Error('No active signing key available');
    }

    try {
      const decrypted = decryptSecret(
        row.private_jwk_encrypted,
        this.config.encryptionMasterKey,
        'signing-keys-jwk'
      );
      const parsedJwk = JSON.parse(decrypted) as JWK;
      const privateKey = await importJWK(parsedJwk, 'RS256');
      this.cachedActiveKey = { kid: row.kid, privateKey };
      return this.cachedActiveKey;
    } catch {
      // If dev ephemeral master key changed across restarts, rotate seamlessly
      await this.db.query(`UPDATE signing_keys SET status = 'revoked' WHERE kid = $1`, [row.kid]);
      await this.generateAndStoreKey();
      return this.cachedActiveKey!;
    }
  }

  async signJwt(params: {
    subject: string;
    audience: string | string[];
    expiresInSeconds: number;
    jti?: string;
    claims: Record<string, unknown>;
    issuer?: string;
  }): Promise<{ token: string; kid: string }> {
    const { kid, privateKey } = await this.getActiveSigner();
    const builder = new SignJWT(params.claims)
      .setProtectedHeader({ alg: 'RS256', kid, typ: 'JWT' })
      .setIssuer(params.issuer || this.config.issuerUrl)
      .setSubject(params.subject)
      .setAudience(params.audience)
      .setIssuedAt()
      .setExpirationTime(`${params.expiresInSeconds}s`);

    if (params.jti) {
      builder.setJti(params.jti);
    }

    const token = await builder.sign(privateKey);
    return { token, kid };
  }

  async verifyJwt(token: string, expectedAudience?: string): Promise<JWTPayload> {
    const jwks = await this.getPublicJwks();
    const parts = token.split('.');
    if (parts.length !== 3) throw new Error('Malformed JWT');
    const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')) as { kid?: string };
    const matchedJwk = jwks.keys.find((k) => k.kid === header.kid);
    if (!matchedJwk) {
      throw new Error('Unknown or revoked signing key');
    }
    const pubKey = await importJWK(matchedJwk, 'RS256');
    const { payload } = await jwtVerify(token, pubKey, {
      audience: expectedAudience,
    });
    return payload;
  }
}
