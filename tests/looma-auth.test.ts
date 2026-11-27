import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import * as OTPAuth from 'otpauth';
import { createLocalJWKSet, jwtVerify } from 'jose';
import { buildApp } from '../server/app.ts';
import {
  decryptSecret,
  encryptSecret,
  evaluatePasswordStrength,
  generateLoomaUid,
  hashPassword,
  verifyPassword,
  verifyPkceS256,
} from '../server/services/crypto.ts';
import { parseUserAgent } from '../server/services/sessions.ts';
import { verifyAuditChain } from '../server/services/audit.ts';

function extractCookie(setCookieHeader: string | string[] | undefined): string {
  if (!setCookieHeader) return '';
  const first = Array.isArray(setCookieHeader) ? setCookieHeader[0] : setCookieHeader;
  return first.split(';')[0];
}

test('Unit: cryptographic primitives (Argon2id, AES-256-GCM, PKCE S256, Looma UID, UA parser)', async () => {
  const uid1 = generateLoomaUid();
  const uid2 = generateLoomaUid();
  assert.match(uid1, /^lm_[a-z2-9]{24}$/);
  assert.notEqual(uid1, uid2);

  const pwHash = await hashPassword('Looma!StrongPass2026');
  assert.ok(pwHash.startsWith('$argon2id$'), 'Password hash must use Argon2id');
  assert.equal(await verifyPassword(pwHash, 'Looma!StrongPass2026'), true);
  assert.equal(await verifyPassword(pwHash, 'WrongPassword!123'), false);

  const key = crypto.randomBytes(32).toString('hex');
  const enc = encryptSecret('TOP_SECRET_TOTP_SEED', key, 'totp-secret');
  assert.ok(enc.startsWith('v1.'));
  assert.equal(decryptSecret(enc, key, 'totp-secret'), 'TOP_SECRET_TOTP_SEED');
  assert.throws(() => decryptSecret(enc, key, 'wrong-purpose'));

  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  assert.equal(verifyPkceS256(verifier, challenge), true);
  assert.equal(verifyPkceS256('wrong_verifier_'.padEnd(48, 'x'), challenge), false);

  assert.equal(evaluatePasswordStrength('weak').valid, false);
  assert.equal(evaluatePasswordStrength('Ab1!xyz').valid, false);
  assert.equal(evaluatePasswordStrength('Abcd12!9').valid, true);
  assert.equal(evaluatePasswordStrength('Strong#Identity2026').valid, true);

  const ua = parseUserAgent('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/126.0.0.0');
  assert.equal(ua.browser, 'Chrome');
  assert.equal(ua.os, 'macOS');
});

test('Integration, Security & OAuth 2.0 / OIDC Conformance Suite', async () => {
  const built = await buildApp({
    inMemoryDb: true,
    logger: false,
    configOverrides: { isTest: true, isProduction: false, issuerUrl: 'http://localhost:3000' },
  });
  const { app, db } = built;

  try {
    // 1. OIDC Discovery & JWKS (public keys only — never expose private fields)
    const discoveryRes = await app.inject({ method: 'GET', url: '/.well-known/openid-configuration' });
    assert.equal(discoveryRes.statusCode, 200);
    const discovery = discoveryRes.json();
    assert.equal(discovery.issuer, 'http://localhost:3000');
    assert.deepEqual(discovery.code_challenge_methods_supported, ['S256']);
    assert.deepEqual(discovery.id_token_signing_alg_values_supported, ['RS256']);

    const jwksRes = await app.inject({ method: 'GET', url: '/.well-known/jwks.json' });
    assert.equal(jwksRes.statusCode, 200);
    const jwks = jwksRes.json();
    assert.ok(Array.isArray(jwks.keys) && jwks.keys.length >= 1);
    for (const k of jwks.keys) {
      assert.equal(k.kty, 'RSA');
      assert.equal(k.d, undefined, 'JWKS must NEVER expose private exponent d');
      assert.equal(k.p, undefined, 'JWKS must NEVER expose private prime p');
      assert.equal(k.q, undefined, 'JWKS must NEVER expose private prime q');
    }

    // 2. First-run admin bootstrap (one-time atomic claim)
    const bootStatus1 = await app.inject({ method: 'GET', url: '/api/v1/bootstrap/status' });
    assert.equal(bootStatus1.json().initialized, false);

    const adminBoot = await app.inject({
      method: 'POST',
      url: '/api/v1/bootstrap/admin',
      payload: {
        firstName: 'Elena',
        lastName: 'Vance',
        username: 'elena.admin',
        email: 'elena.admin@looma.app',
        password: 'Admin!VaultPassword2026',
      },
    });
    assert.equal(adminBoot.statusCode, 201);
    const adminCookie = extractCookie(adminBoot.headers['set-cookie']);
    const adminCsrf = adminBoot.json().csrfToken;
    assert.ok(adminCookie && adminCsrf);

    // Second bootstrap attempt must fail with 409
    const secondBoot = await app.inject({
      method: 'POST',
      url: '/api/v1/bootstrap/admin',
      payload: {
        firstName: 'Rogue',
        lastName: 'Actor',
        username: 'rogue',
        email: 'rogue@looma.app',
        password: 'Rogue!Password2026',
      },
    });
    assert.equal(secondBoot.statusCode, 409);

    // 3. Register regular member + verify email + CSRF enforcement
    const regRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: {
        firstName: 'Marcus',
        lastName: 'Cole',
        username: 'marcus.cole',
        email: 'marcus@example.com',
        password: 'Marcus!Identity2026',
        dateOfBirth: '1994-05-14',
        accountType: 'business',
        businessName: 'Cole Media Group',
      },
    });
    assert.equal(regRes.statusCode, 201);
    const regBody = regRes.json();
    const memberCookie = extractCookie(regRes.headers['set-cookie']);
    const memberCsrf = regBody.csrfToken;
    const memberLoomaUid = regBody.user.loomaUid;
    assert.match(memberLoomaUid, /^lm_/);
    assert.ok(regBody.devVerificationToken);

    // CSRF rejection test on cookie-authenticated mutation without X-CSRF-Token
    const csrfFail = await app.inject({
      method: 'PATCH',
      url: '/api/v1/account/personal',
      headers: { cookie: memberCookie },
      payload: { firstName: 'Marcus', lastName: 'Cole' },
    });
    assert.equal(csrfFail.statusCode, 403);

    // Verify email token
    const verifyRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/verify-email',
      payload: { token: regBody.devVerificationToken },
    });
    assert.equal(verifyRes.statusCode, 200);
    assert.equal(verifyRes.json().verified, true);

    // Member cannot access admin routes (strict RBAC)
    const memberAdminAttempt = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/users',
      headers: { cookie: memberCookie },
    });
    assert.equal(memberAdminAttempt.statusCode, 403);

    // 4. TOTP MFA enrollment, recovery codes, and MFA-protected login
    const totpSetup = await app.inject({
      method: 'POST',
      url: '/api/v1/account/mfa/totp/setup',
      headers: { cookie: memberCookie, 'x-csrf-token': memberCsrf },
      payload: { label: 'Primary Authenticator' },
    });
    assert.equal(totpSetup.statusCode, 201);
    const { methodId, secret } = totpSetup.json();
    const liveTotp = new OTPAuth.TOTP({
      issuer: 'Looma Auth',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(secret),
    });

    const totpConfirm = await app.inject({
      method: 'POST',
      url: '/api/v1/account/mfa/totp/confirm',
      headers: { cookie: memberCookie, 'x-csrf-token': memberCsrf },
      payload: { methodId, code: liveTotp.generate() },
    });
    assert.equal(totpConfirm.statusCode, 200);
    assert.equal(totpConfirm.json().enabled, true);
    assert.equal(totpConfirm.json().recoveryCodes.length, 10);

    // Login now requires MFA step
    const mfaLogin = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: { identifier: 'marcus.cole', password: 'Marcus!Identity2026' },
    });
    assert.equal(mfaLogin.statusCode, 200);
    assert.equal(mfaLogin.json().mfaRequired, true);

    const mfaComplete = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/mfa/verify',
      payload: { mfaTicket: mfaLogin.json().mfaTicket, code: liveTotp.generate() },
    });
    assert.equal(mfaComplete.statusCode, 200);
    assert.equal(mfaComplete.json().authenticated, true);

    // 5. OAuth 2.0 + PKCE + OIDC Authorization Code Flow against first-party Looma Ads client
    const codeVerifier = crypto.randomBytes(32).toString('base64url');
    const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
    const redirectUri = 'http://localhost:3000/developer/oauth-callback';

    // Reject unregistered redirect URI
    const badRedirect = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?client_id=looma_ads_console&redirect_uri=${encodeURIComponent('https://evil.example/cb')}&response_type=code&scope=openid&code_challenge=${codeChallenge}&code_challenge_method=S256`,
    });
    assert.equal(badRedirect.statusCode, 400);
    assert.equal(badRedirect.json().error, 'invalid_redirect_uri');

    // Approve consent for Looma Ads
    const consentRes = await app.inject({
      method: 'POST',
      url: '/api/v1/oauth/authorize/decision',
      headers: { cookie: memberCookie, 'x-csrf-token': memberCsrf },
      payload: {
        decision: 'approve',
        client_id: 'looma_ads_console',
        redirect_uri: redirectUri,
        response_type: 'code',
        scope: 'openid profile email offline_access business:read ads:campaigns',
        state: 'st_test_123',
        code_challenge: codeChallenge,
        code_challenge_method: 'S256',
        nonce: 'nonce_xyz',
      },
    });
    assert.equal(consentRes.statusCode, 200);
    const { code } = consentRes.json();
    assert.ok(code);

    // Wrong PKCE verifier rejected
    const badPkce = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      payload: {
        grant_type: 'authorization_code',
        client_id: 'looma_ads_console',
        code,
        redirect_uri: redirectUri,
        code_verifier: 'wrong_verifier_'.padEnd(50, 'a'),
      },
    });
    assert.equal(badPkce.statusCode, 400);

    // Valid PKCE token exchange
    const tokenRes = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      payload: {
        grant_type: 'authorization_code',
        client_id: 'looma_ads_console',
        code,
        redirect_uri: redirectUri,
        code_verifier: codeVerifier,
      },
    });
    assert.equal(tokenRes.statusCode, 200);
    const tokens = tokenRes.json();
    assert.ok(tokens.access_token && tokens.id_token && tokens.refresh_token);

    // Verify RS256 ID Token cryptographically using public JWKS
    const jwksVerifier = createLocalJWKSet(jwks);
    const verifiedId = await jwtVerify(tokens.id_token, jwksVerifier, {
      issuer: 'http://localhost:3000',
      audience: 'looma_ads_console',
    });
    assert.equal(verifiedId.payload.sub, memberLoomaUid);
    assert.equal(verifiedId.payload.nonce, 'nonce_xyz');
    assert.equal(verifiedId.payload.email, 'marcus@example.com');
    assert.equal(verifiedId.payload.business_name, 'Cole Media Group');

    // Call OIDC UserInfo with Bearer access token
    const userInfoRes = await app.inject({
      method: 'GET',
      url: '/oauth/userinfo',
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    assert.equal(userInfoRes.statusCode, 200);
    assert.equal(userInfoRes.json().sub, memberLoomaUid);
    assert.equal(userInfoRes.json().email, 'marcus@example.com');

    // Refresh Token Rotation & Reuse Detection
    const rotRes = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      payload: {
        grant_type: 'refresh_token',
        client_id: 'looma_ads_console',
        refresh_token: tokens.refresh_token,
      },
    });
    assert.equal(rotRes.statusCode, 200);
    const rotatedTokens = rotRes.json();
    assert.notEqual(rotatedTokens.refresh_token, tokens.refresh_token);

    // Replaying the OLD refresh token triggers reuse detection & revokes the ENTIRE family!
    const reuseRes = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      payload: {
        grant_type: 'refresh_token',
        client_id: 'looma_ads_console',
        refresh_token: tokens.refresh_token,
      },
    });
    assert.equal(reuseRes.statusCode, 400);

    // The newly rotated refresh token must NOW also be revoked due to family compromise!
    const afterCompromise = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      payload: {
        grant_type: 'refresh_token',
        client_id: 'looma_ads_console',
        refresh_token: rotatedTokens.refresh_token,
      },
    });
    assert.equal(afterCompromise.statusCode, 400);

    // 6. Third-party OAuth client registration starts as pending_review until Admin approves
    const devReg = await app.inject({
      method: 'POST',
      url: '/api/v1/developer/clients',
      headers: { cookie: memberCookie, 'x-csrf-token': memberCsrf },
      payload: {
        name: 'External Studio App',
        description: 'Third-party analytics dashboard',
        homepageUrl: 'https://studio.example.com',
        isConfidential: true,
        redirectUris: ['https://studio.example.com/callback'],
        allowedScopes: ['openid', 'profile'],
      },
    });
    assert.equal(devReg.statusCode, 201);
    assert.equal(devReg.json().approvalStatus, 'pending_review');

    // Unapproved third-party app blocked at /oauth/authorize
    const blockedAuth = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?client_id=${devReg.json().clientId}&redirect_uri=${encodeURIComponent('https://studio.example.com/callback')}&response_type=code&scope=openid&code_challenge=${codeChallenge}&code_challenge_method=S256`,
    });
    assert.equal(blockedAuth.statusCode, 403);

    // Admin inspects users — NEVER returns password_hash!
    const adminUsersRes = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/users',
      headers: { cookie: adminCookie },
    });
    assert.equal(adminUsersRes.statusCode, 200);
    const adminUsersJson = JSON.stringify(adminUsersRes.json());
    assert.equal(adminUsersJson.includes('password_hash'), false, 'Admin API must NEVER expose password_hash');
    assert.equal(adminUsersJson.includes('$argon2id$'), false, 'Admin API must NEVER expose Argon2id hashes');

    // Admin approves third-party app and verifies tamper-evident audit chain
    const approveRes = await app.inject({
      method: 'POST',
      url: `/api/v1/admin/clients/${devReg.json().id}/status`,
      headers: { cookie: adminCookie, 'x-csrf-token': adminCsrf },
      payload: { status: 'approved', reason: 'Security review passed' },
    });
    assert.equal(approveRes.statusCode, 200);

    const chainCheck = await verifyAuditChain(db);
    assert.equal(chainCheck.valid, true);
    assert.ok(chainCheck.totalRecords >= 2);

    // 7. Brute-force account lockout verification
    for (let i = 0; i < 5; i++) {
      const fail = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/login',
        payload: { identifier: 'marcus@example.com', password: 'Wrong!Password999' },
      });
      if (i < 4) assert.equal(fail.statusCode, 401);
      else assert.equal(fail.statusCode, 423, '5th failed login must lock the account');
    }
  } finally {
    await built.closeAll();
  }
});
