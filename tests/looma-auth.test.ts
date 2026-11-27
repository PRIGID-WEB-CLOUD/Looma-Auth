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
import {
  DEVELOPER_CONSOLE_CLIENT_ID,
  canAccessAdminApp,
  canAccessDeveloperApp,
  canAccessUserApp,
  isAdminRole,
} from '../server/services/roles.ts';
import { resolveWebAuthnContext } from '../server/services/origin.ts';
import { isValidAvatarValue, parseAvatarDataUri } from '../server/services/avatar.ts';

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

  // Strict 3-app role policy: only admin / super_admin override all 3 apps
  assert.equal(canAccessUserApp('user'), true);
  assert.equal(canAccessDeveloperApp('user'), false);
  assert.equal(canAccessAdminApp('user'), false);

  assert.equal(canAccessUserApp('developer'), false);
  assert.equal(canAccessDeveloperApp('developer'), true);
  assert.equal(canAccessAdminApp('developer'), false);

  for (const adminRole of ['admin', 'super_admin'] as const) {
    assert.equal(isAdminRole(adminRole), true);
    assert.equal(canAccessUserApp(adminRole), true);
    assert.equal(canAccessDeveloperApp(adminRole), true);
    assert.equal(canAccessAdminApp(adminRole), true);
  }

  // WebAuthn proxy origin resolution: Cloud Run TLS-terminated proxy must resolve https:// (never http://)
  const cloudRunCtx = resolveWebAuthnContext(
    {
      headers: {
        host: 'ais-dev-uiha5gp3hg5e4ivlrwzc6r-540226534213.europe-west2.run.app',
        origin: 'https://ais-dev-uiha5gp3hg5e4ivlrwzc6r-540226534213.europe-west2.run.app',
      },
      protocol: 'http',
    },
    'http://localhost:3000',
    'localhost'
  );
  assert.equal(
    cloudRunCtx.origin,
    'https://ais-dev-uiha5gp3hg5e4ivlrwzc6r-540226534213.europe-west2.run.app'
  );
  assert.equal(
    cloudRunCtx.rpID,
    'ais-dev-uiha5gp3hg5e4ivlrwzc6r-540226534213.europe-west2.run.app'
  );
  assert.ok(
    cloudRunCtx.expectedOrigins.includes(
      'https://ais-dev-uiha5gp3hg5e4ivlrwzc6r-540226534213.europe-west2.run.app'
    )
  );

  // Even without Origin or x-forwarded-proto, non-localhost hosts resolve to https:// and never trust evil Origin
  const spoofedOriginCtx = resolveWebAuthnContext(
    {
      headers: {
        host: 'auth.looma.example.com',
        origin: 'https://evil.attacker.com',
      },
      protocol: 'http',
    },
    'http://localhost:3000',
    'localhost'
  );
  assert.equal(spoofedOriginCtx.origin, 'https://auth.looma.example.com');
  assert.equal(spoofedOriginCtx.expectedOrigins.includes('https://evil.attacker.com'), false);

  // Localhost stays http://localhost:3000
  const localCtx = resolveWebAuthnContext(
    { headers: { host: 'localhost:3000' }, protocol: 'http' },
    'http://localhost:3000',
    'localhost'
  );
  assert.equal(localCtx.origin, 'http://localhost:3000');
  assert.equal(localCtx.rpID, 'localhost');

  // Local avatar raster validation: valid 1x1 PNG passes; SVG XSS and spoofed magic bytes fail
  const tinyPngBase64 =
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a8b8AAAAASUVORK5CYII=';
  const tinyPngDataUri = `data:image/png;base64,${tinyPngBase64}`;
  assert.equal(isValidAvatarValue(tinyPngDataUri), true);
  assert.equal(parseAvatarDataUri(tinyPngDataUri)?.mimeType, 'image/png');
  assert.equal(
    isValidAvatarValue('data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+'),
    false,
    'SVG data URIs must be rejected'
  );
  assert.equal(
    isValidAvatarValue('data:image/png;base64,bm90LWEtcmVhbC1wbmctZmlsZQ=='),
    false,
    'Spoofed PNG magic bytes must be rejected'
  );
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

    // 6. Strict 3-App Role Architecture & Independent Developer Platform OAuth Consent Flow
    const devRedirectUri = 'http://localhost:3000/developer/auth/callback';

    // 6a. Regular `user` account CANNOT access Developer API via session cookie (401)
    const userDevCookieAttempt = await app.inject({
      method: 'GET',
      url: '/api/v1/developer/clients',
      headers: { cookie: memberCookie },
    });
    assert.equal(userDevCookieAttempt.statusCode, 401);

    // 6b. Regular `user` account is blocked by role policy on the dynamic Developer Consent Page (403)
    const userDevVerifier = crypto.randomBytes(32).toString('base64url');
    const userDevChallenge = crypto.createHash('sha256').update(userDevVerifier).digest('base64url');
    const userDevContext = await app.inject({
      method: 'GET',
      url: `/api/v1/oauth/authorize/context?client_id=${DEVELOPER_CONSOLE_CLIENT_ID}&redirect_uri=${encodeURIComponent(devRedirectUri)}&response_type=code&scope=${encodeURIComponent('openid profile email developer:read developer:write')}&code_challenge=${userDevChallenge}&code_challenge_method=S256`,
      headers: { cookie: memberCookie },
    });
    assert.equal(userDevContext.statusCode, 200);
    assert.equal(userDevContext.json().rolePolicy.eligible, false);
    assert.equal(userDevContext.json().rolePolicy.requiresDeveloperRole, true);

    const userDevDecision = await app.inject({
      method: 'POST',
      url: '/api/v1/oauth/authorize/decision',
      headers: { cookie: memberCookie, 'x-csrf-token': memberCsrf },
      payload: {
        decision: 'approve',
        client_id: DEVELOPER_CONSOLE_CLIENT_ID,
        redirect_uri: devRedirectUri,
        response_type: 'code',
        scope: 'openid profile email developer:read developer:write',
        state: 'st_user_blocked',
        code_challenge: userDevChallenge,
        code_challenge_method: 'S256',
      },
    });
    assert.equal(userDevDecision.statusCode, 403);
    assert.equal(userDevDecision.json().error, 'role_not_authorized');

    // 6c. Register a dedicated `developer` role account
    const devAccountReg = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: {
        firstName: 'Nadia',
        lastName: 'Chen',
        username: 'nadia.dev',
        email: 'nadia.dev@example.com',
        password: 'Nadia!DevPass2026',
        role: 'developer',
      },
    });
    assert.equal(devAccountReg.statusCode, 201);
    const devAccountBody = devAccountReg.json();
    const devAccountCookie = extractCookie(devAccountReg.headers['set-cookie']);
    const devAccountCsrf = devAccountBody.csrfToken;
    const devAccountId = devAccountBody.user.id;
    assert.equal(devAccountBody.user.role, 'developer');

    // Developer account CANNOT access User Account Center (403) or Admin Console (403)
    const devUserAppAttempt = await app.inject({
      method: 'GET',
      url: '/api/v1/account/overview',
      headers: { cookie: devAccountCookie },
    });
    assert.equal(devUserAppAttempt.statusCode, 403);
    assert.equal(devUserAppAttempt.json().error, 'role_forbidden');

    const devAdminAttempt = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/users',
      headers: { cookie: devAccountCookie },
    });
    assert.equal(devAdminAttempt.statusCode, 403);

    // Developer account CANNOT access Developer API via Looma Auth session cookie alone (must authorize via OAuth Consent!)
    const devCookieOnlyAttempt = await app.inject({
      method: 'GET',
      url: '/api/v1/developer/clients',
      headers: { cookie: devAccountCookie },
    });
    assert.equal(devCookieOnlyAttempt.statusCode, 401);

    // Developer completes OAuth 2.0 + PKCE Consent for looma_developer_console
    const devVerifier = crypto.randomBytes(32).toString('base64url');
    const devChallenge = crypto.createHash('sha256').update(devVerifier).digest('base64url');
    const devConsentCtx = await app.inject({
      method: 'GET',
      url: `/api/v1/oauth/authorize/context?client_id=${DEVELOPER_CONSOLE_CLIENT_ID}&redirect_uri=${encodeURIComponent(devRedirectUri)}&response_type=code&scope=${encodeURIComponent('openid profile email offline_access developer:read developer:write')}&code_challenge=${devChallenge}&code_challenge_method=S256`,
      headers: { cookie: devAccountCookie },
    });
    assert.equal(devConsentCtx.statusCode, 200);
    const devConsentJson = devConsentCtx.json();
    assert.equal(devConsentJson.rolePolicy.eligible, true);
    assert.equal(devConsentJson.rolePolicy.isAdminOverride, undefined, 'Public consent context must not expose isAdminOverride');
    assert.equal(devConsentJson.client.id, undefined, 'Public consent context must not expose internal DB id');
    assert.equal(devConsentJson.client.ecosystemAppKey, undefined, 'Public consent context must not expose ecosystemAppKey');
    assert.equal(devConsentJson.rolePolicy.currentUserRole, undefined, 'Public consent context must not expose currentUserRole');

    const devConsentDecision = await app.inject({
      method: 'POST',
      url: '/api/v1/oauth/authorize/decision',
      headers: { cookie: devAccountCookie, 'x-csrf-token': devAccountCsrf },
      payload: {
        decision: 'approve',
        client_id: DEVELOPER_CONSOLE_CLIENT_ID,
        redirect_uri: devRedirectUri,
        response_type: 'code',
        scope: 'openid profile email offline_access developer:read developer:write',
        approved_scopes: ['openid', 'profile', 'email', 'offline_access', 'developer:read', 'developer:write'],
        state: 'st_dev_ok',
        code_challenge: devChallenge,
        code_challenge_method: 'S256',
      },
    });
    assert.equal(devConsentDecision.statusCode, 200);
    const devTokenRes = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      payload: {
        grant_type: 'authorization_code',
        client_id: DEVELOPER_CONSOLE_CLIENT_ID,
        code: devConsentDecision.json().code,
        redirect_uri: devRedirectUri,
        code_verifier: devVerifier,
      },
    });
    assert.equal(devTokenRes.statusCode, 200);
    const devAccessToken = devTokenRes.json().access_token;
    assert.ok(devAccessToken);

    const devSessionRes = await app.inject({
      method: 'GET',
      url: '/api/v1/developer/session',
      headers: { authorization: `Bearer ${devAccessToken}` },
    });
    assert.equal(devSessionRes.statusCode, 200);
    assert.equal(devSessionRes.json().user.role, 'developer');
    assert.equal(devSessionRes.json().isAdminOverride, false);

    // Developer uploads a local PNG profile image and updates shared profile data
    const samplePngDataUri =
      'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a8b8AAAAASUVORK5CYII=';
    const devSvgReject = await app.inject({
      method: 'PATCH',
      url: '/api/v1/developer/profile',
      headers: { authorization: `Bearer ${devAccessToken}` },
      payload: {
        displayName: 'Nadia Chen',
        username: 'nadia.dev',
        bio: 'Platform Engineer',
        avatarUrl: 'data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+',
      },
    });
    assert.equal(devSvgReject.statusCode, 400);

    const devProfileUpdate = await app.inject({
      method: 'PATCH',
      url: '/api/v1/developer/profile',
      headers: { authorization: `Bearer ${devAccessToken}` },
      payload: {
        displayName: 'Nadia Chen (Lead)',
        username: 'nadia.dev',
        bio: 'Identity & OAuth Engineer',
        avatarUrl: samplePngDataUri,
      },
    });
    assert.equal(devProfileUpdate.statusCode, 200);
    assert.equal(devProfileUpdate.json().user.displayName, 'Nadia Chen (Lead)');
    assert.equal(devProfileUpdate.json().user.avatarUrl, samplePngDataUri);

    const devLoomaUid = devProfileUpdate.json().user.loomaUid;

    // Public avatar endpoint serves decoded PNG bytes with nosniff
    const avatarRes = await app.inject({
      method: 'GET',
      url: `/api/v1/avatars/${devLoomaUid}`,
    });
    assert.equal(avatarRes.statusCode, 200);
    assert.equal(avatarRes.headers['content-type'], 'image/png');
    assert.equal(avatarRes.headers['x-content-type-options'], 'nosniff');

    // OIDC /oauth/userinfo reflects the updated developer profile and compact avatar URL everywhere
    const devUserInfo = await app.inject({
      method: 'GET',
      url: '/oauth/userinfo',
      headers: { authorization: `Bearer ${devAccessToken}` },
    });
    assert.equal(devUserInfo.statusCode, 200);
    assert.equal(devUserInfo.json().name, 'Nadia Chen (Lead)');
    assert.ok(String(devUserInfo.json().picture).endsWith(`/api/v1/avatars/${devLoomaUid}`));

    // Third-party OAuth client registration with Developer Bearer token starts as pending_review until Admin approves
    const devReg = await app.inject({
      method: 'POST',
      url: '/api/v1/developer/clients',
      headers: { authorization: `Bearer ${devAccessToken}` },
      payload: {
        name: 'External Studio App',
        description: 'Third-party analytics dashboard',
        homepageUrl: 'https://studio.example.com',
        logoUrl: 'https://studio.example.com/icon.png',
        isConfidential: true,
        redirectUris: ['https://studio.example.com/callback'],
        allowedScopes: ['openid', 'profile'],
      },
    });
    assert.equal(devReg.statusCode, 201);
    assert.equal(devReg.json().approvalStatus, 'pending_review');
    const createdClientId = devReg.json().id;

    // Developer READ single app
    const devReadSingle = await app.inject({
      method: 'GET',
      url: `/api/v1/developer/clients/${createdClientId}`,
      headers: { authorization: `Bearer ${devAccessToken}` },
    });
    assert.equal(devReadSingle.statusCode, 200);
    assert.equal(devReadSingle.json().client.name, 'External Studio App');
    assert.equal(devReadSingle.json().client.logo_url, 'https://studio.example.com/icon.png');
    assert.equal(devReadSingle.json().client.canDelete, true);

    // Developer UPDATE all fields (name, description, homepageUrl, logoUrl, redirectUris, allowedScopes)
    const devUpdate = await app.inject({
      method: 'PATCH',
      url: `/api/v1/developer/clients/${createdClientId}`,
      headers: { authorization: `Bearer ${devAccessToken}` },
      payload: {
        name: 'External Studio Pro',
        description: 'Updated analytics portal',
        homepageUrl: 'https://pro.studio.example.com',
        logoUrl: 'https://pro.studio.example.com/logo.png',
        redirectUris: ['https://pro.studio.example.com/callback'],
        allowedScopes: ['openid', 'profile', 'email'],
      },
    });
    assert.equal(devUpdate.statusCode, 200);
    const devReadUpdated = await app.inject({
      method: 'GET',
      url: `/api/v1/developer/clients/${createdClientId}`,
      headers: { authorization: `Bearer ${devAccessToken}` },
    });
    assert.equal(devReadUpdated.statusCode, 200);
    assert.equal(devReadUpdated.json().client.name, 'External Studio Pro');
    assert.equal(devReadUpdated.json().client.homepage_url, 'https://pro.studio.example.com');
    assert.equal(devReadUpdated.json().client.logo_url, 'https://pro.studio.example.com/logo.png');

    // Unified Developer Activity Logs endpoint
    const devAllEvents = await app.inject({
      method: 'GET',
      url: '/api/v1/developer/events',
      headers: { authorization: `Bearer ${devAccessToken}` },
    });
    assert.equal(devAllEvents.statusCode, 200);
    assert.ok(Array.isArray(devAllEvents.json().events));

    // Developer can create & DELETE their own app, and CANNOT delete first-party ecosystem apps
    const tempAppReg = await app.inject({
      method: 'POST',
      url: '/api/v1/developer/clients',
      headers: { authorization: `Bearer ${devAccessToken}` },
      payload: {
        name: 'Disposable Dev App',
        description: 'Temporary test client',
        homepageUrl: 'https://temp.example.com',
        isConfidential: false,
        redirectUris: ['https://temp.example.com/cb'],
        allowedScopes: ['openid'],
      },
    });
    assert.equal(tempAppReg.statusCode, 201);
    const tempAppId = tempAppReg.json().id;

    const devDeleteOwn = await app.inject({
      method: 'DELETE',
      url: `/api/v1/developer/clients/${tempAppId}`,
      headers: { authorization: `Bearer ${devAccessToken}` },
    });
    assert.equal(devDeleteOwn.statusCode, 200);
    assert.equal(devDeleteOwn.json().deleted, true);

    const devReadDeleted = await app.inject({
      method: 'GET',
      url: `/api/v1/developer/clients/${tempAppId}`,
      headers: { authorization: `Bearer ${devAccessToken}` },
    });
    assert.equal(devReadDeleted.statusCode, 404);

    // First-party ecosystem app cannot be deleted (403)
    const devClientsList = await app.inject({
      method: 'GET',
      url: '/api/v1/developer/clients',
      headers: { authorization: `Bearer ${devAccessToken}` },
    });
    const firstPartyApp = devClientsList.json().clients.find((c: { client_type: string }) => c.client_type === 'first_party');
    assert.ok(firstPartyApp);
    const deleteFirstParty = await app.inject({
      method: 'DELETE',
      url: `/api/v1/developer/clients/${firstPartyApp.id}`,
      headers: { authorization: `Bearer ${devAccessToken}` },
    });
    assert.equal(deleteFirstParty.statusCode, 403);

    // Unapproved third-party app blocked at /oauth/authorize
    const blockedAuth = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?client_id=${devReg.json().clientId}&redirect_uri=${encodeURIComponent('https://pro.studio.example.com/callback')}&response_type=code&scope=openid&code_challenge=${codeChallenge}&code_challenge_method=S256`,
    });
    assert.equal(blockedAuth.statusCode, 403);

    // 6d. Admin Override across all 3 apps (Admin -> Account Center OK, Admin -> Admin Console OK, Admin -> Developer Platform requires explicit OAuth Consent!)
    const adminAccountOverride = await app.inject({
      method: 'GET',
      url: '/api/v1/account/overview',
      headers: { cookie: adminCookie },
    });
    assert.equal(adminAccountOverride.statusCode, 200);

    // Admin is NOT auto-authenticated into Developer Platform via session cookie
    const adminDevCookieOnly = await app.inject({
      method: 'GET',
      url: '/api/v1/developer/clients',
      headers: { cookie: adminCookie },
    });
    assert.equal(adminDevCookieOnly.statusCode, 401);

    // Admin authorizes Developer Platform explicitly via OAuth 2.0 Consent (Administrator Override)
    const adminDevVerifier = crypto.randomBytes(32).toString('base64url');
    const adminDevChallenge = crypto.createHash('sha256').update(adminDevVerifier).digest('base64url');
    const adminDevCtx = await app.inject({
      method: 'GET',
      url: `/api/v1/oauth/authorize/context?client_id=${DEVELOPER_CONSOLE_CLIENT_ID}&redirect_uri=${encodeURIComponent(devRedirectUri)}&response_type=code&scope=${encodeURIComponent('openid profile email developer:read developer:write')}&code_challenge=${adminDevChallenge}&code_challenge_method=S256`,
      headers: { cookie: adminCookie },
    });
    assert.equal(adminDevCtx.statusCode, 200);
    assert.equal(adminDevCtx.json().rolePolicy.eligible, true);
    assert.equal(adminDevCtx.json().rolePolicy.isAdminOverride, undefined, 'Public consent context must not leak admin override status');

    const adminDevDecision = await app.inject({
      method: 'POST',
      url: '/api/v1/oauth/authorize/decision',
      headers: { cookie: adminCookie, 'x-csrf-token': adminCsrf },
      payload: {
        decision: 'approve',
        client_id: DEVELOPER_CONSOLE_CLIENT_ID,
        redirect_uri: devRedirectUri,
        response_type: 'code',
        scope: 'openid profile email developer:read developer:write',
        state: 'st_admin_override',
        code_challenge: adminDevChallenge,
        code_challenge_method: 'S256',
      },
    });
    assert.equal(adminDevDecision.statusCode, 200);

    const adminDevTokens = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      payload: {
        grant_type: 'authorization_code',
        client_id: DEVELOPER_CONSOLE_CLIENT_ID,
        code: adminDevDecision.json().code,
        redirect_uri: devRedirectUri,
        code_verifier: adminDevVerifier,
      },
    });
    assert.equal(adminDevTokens.statusCode, 200);

    const adminDevSession = await app.inject({
      method: 'GET',
      url: '/api/v1/developer/session',
      headers: { authorization: `Bearer ${adminDevTokens.json().access_token}` },
    });
    assert.equal(adminDevSession.statusCode, 200);
    assert.equal(adminDevSession.json().isAdminOverride, true);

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

    // Admin demotes developer account to `user` -> immediately revokes Developer Platform Bearer token!
    const demoteRes = await app.inject({
      method: 'PATCH',
      url: `/api/v1/admin/users/${devAccountId}/role`,
      headers: { cookie: adminCookie, 'x-csrf-token': adminCsrf },
      payload: { role: 'user', reason: 'Moved off engineering team' },
    });
    assert.equal(demoteRes.statusCode, 200);
    assert.equal(demoteRes.json().role, 'user');

    const revokedDevCall = await app.inject({
      method: 'GET',
      url: '/api/v1/developer/clients',
      headers: { authorization: `Bearer ${devAccessToken}` },
    });
    assert.equal(revokedDevCall.statusCode, 401);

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
    assert.ok(chainCheck.totalRecords >= 3);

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
