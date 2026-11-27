/**
 * Secure Origin & WebAuthn RP ID resolution behind TLS-terminating reverse proxies (Cloud Run, Nginx, etc.).
 * Never trusts arbitrary third-party Origin headers; only upgrades to HTTPS when the host matches
 * or when serving a non-localhost hostname (where browsers strictly require HTTPS for WebAuthn).
 */

export interface OriginLikeRequest {
  headers: Record<string, unknown>;
  protocol?: string;
}

function firstHeaderValue(val: unknown): string | undefined {
  if (typeof val === 'string') {
    const first = val.split(',')[0]?.trim();
    return first || undefined;
  }
  if (Array.isArray(val) && typeof val[0] === 'string') {
    const first = val[0].split(',')[0]?.trim();
    return first || undefined;
  }
  return undefined;
}

export function isLocalHostname(hostOrHostname: string): boolean {
  const cleaned = hostOrHostname.trim().toLowerCase();
  if (!cleaned) return true;
  if (cleaned.startsWith('[')) {
    const bracketEnd = cleaned.indexOf(']');
    const ipv6 = bracketEnd > 0 ? cleaned.slice(1, bracketEnd) : cleaned;
    return ipv6 === '::1';
  }
  const hostname = cleaned.split(':')[0];
  return (
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '0.0.0.0' ||
    hostname.endsWith('.localhost')
  );
}

/**
 * Resolves the canonical public origin (`scheme://host`) for the incoming request.
 * Handles reverse proxies that terminate TLS at the edge and forward to Node over HTTP
 * without setting `x-forwarded-proto: https`.
 */
export function resolveRequestOrigin(request: OriginLikeRequest, fallbackUrl: string): string {
  const host = firstHeaderValue(request.headers['x-forwarded-host']) || firstHeaderValue(request.headers.host);
  if (!host || host === 'localhost:80') {
    return fallbackUrl.replace(/\/+$/, '');
  }

  const forwardedProto = firstHeaderValue(request.headers['x-forwarded-proto'])?.toLowerCase();
  const originHeader = firstHeaderValue(request.headers.origin);
  const local = isLocalHostname(host);

  let proto: 'http' | 'https';

  if (forwardedProto === 'https') {
    proto = 'https';
  } else if (originHeader) {
    // Only honor https from Origin if its host matches the request Host exactly (prevents origin spoofing)
    let matchedHttps = false;
    try {
      const parsedOrigin = new URL(originHeader);
      if (parsedOrigin.protocol === 'https:' && parsedOrigin.host.toLowerCase() === host.toLowerCase()) {
        matchedHttps = true;
      }
    } catch {
      // Ignore malformed Origin header
    }
    if (matchedHttps) {
      proto = 'https';
    } else if (!local) {
      proto = 'https';
    } else if (forwardedProto === 'http') {
      proto = 'http';
    } else {
      proto = request.protocol === 'https' ? 'https' : 'http';
    }
  } else if (!local) {
    // Public/cloud hostnames (e.g. *.run.app) behind a proxy are accessed over HTTPS
    proto = 'https';
  } else if (forwardedProto === 'http') {
    proto = 'http';
  } else {
    proto = request.protocol === 'https' ? 'https' : 'http';
  }

  return `${proto}://${host}`;
}

export interface WebAuthnOriginContext {
  origin: string;
  expectedOrigins: string[];
  rpID: string;
}

/**
 * Resolves WebAuthn RP ID and expectedOrigin allowlist for passkey registration and sign-in.
 */
export function resolveWebAuthnContext(
  request: OriginLikeRequest,
  fallbackUrl: string,
  fallbackRpId: string
): WebAuthnOriginContext {
  const origin = resolveRequestOrigin(request, fallbackUrl);
  let rpID = fallbackRpId;
  try {
    rpID = new URL(origin).hostname;
  } catch {
    rpID = fallbackRpId;
  }

  const expectedSet = new Set<string>([origin]);

  // Also allow the configured fallback URL if it shares the exact same hostname (RP ID)
  try {
    const parsedFallback = new URL(fallbackUrl);
    if (parsedFallback.hostname.toLowerCase() === rpID.toLowerCase()) {
      expectedSet.add(parsedFallback.origin);
    }
  } catch {
    // Ignore invalid fallback URL
  }

  // On non-localhost hosts, WebAuthn always requires https:// — ensure https://<host> is present
  if (!isLocalHostname(rpID)) {
    try {
      const parsed = new URL(origin);
      expectedSet.add(`https://${parsed.host}`);
    } catch {
      // Ignore
    }
  }

  return {
    origin,
    expectedOrigins: Array.from(expectedSet),
    rpID,
  };
}
