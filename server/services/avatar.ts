import { z } from 'zod';

const MAX_AVATAR_BYTES = 512 * 1024; // 512 KiB decoded image payload
const SAFE_DATA_URI_REGEX = /^data:image\/(png|jpeg|jpg|webp|gif);base64,([A-Za-z0-9+/=]+)$/;

export interface ParsedAvatarDataUri {
  mimeType: 'image/png' | 'image/jpeg' | 'image/webp' | 'image/gif';
  buffer: Buffer;
}

/**
 * Strictly parses a base64 image data URI, verifying both the allowed raster MIME type
 * (explicitly excluding SVG/HTML) and binary file magic bytes.
 */
export function parseAvatarDataUri(value: string): ParsedAvatarDataUri | null {
  const match = SAFE_DATA_URI_REGEX.exec(value);
  if (!match) return null;

  const rawSubtype = match[1];
  const base64Body = match[2];

  // Estimate decoded size before allocating buffer
  const estimatedBytes = Math.floor((base64Body.length * 3) / 4);
  if (estimatedBytes === 0 || estimatedBytes > MAX_AVATAR_BYTES) {
    return null;
  }

  const buffer = Buffer.from(base64Body, 'base64');
  if (buffer.length < 8 || buffer.length > MAX_AVATAR_BYTES) {
    return null;
  }

  // Verify raster magic bytes so polyglot or spoofed payloads are rejected
  const isPng =
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47;
  const isJpeg = buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  const isGif =
    buffer[0] === 0x47 &&
    buffer[1] === 0x49 &&
    buffer[2] === 0x46 &&
    buffer[3] === 0x38;
  const isWebp =
    buffer.length >= 12 &&
    buffer[0] === 0x52 &&
    buffer[1] === 0x49 &&
    buffer[2] === 0x46 &&
    buffer[3] === 0x46 &&
    buffer[8] === 0x57 &&
    buffer[9] === 0x45 &&
    buffer[10] === 0x42 &&
    buffer[11] === 0x50;

  if (rawSubtype === 'png' && isPng) return { mimeType: 'image/png', buffer };
  if ((rawSubtype === 'jpeg' || rawSubtype === 'jpg') && isJpeg) return { mimeType: 'image/jpeg', buffer };
  if (rawSubtype === 'gif' && isGif) return { mimeType: 'image/gif', buffer };
  if (rawSubtype === 'webp' && isWebp) return { mimeType: 'image/webp', buffer };

  return null;
}

export function isValidAvatarValue(val: string | null | undefined): boolean {
  if (!val) return true;
  if (val.startsWith('data:image/')) {
    return parseAvatarDataUri(val) !== null;
  }
  if (val.length > 500) return false;
  if (val.startsWith('/src/assets/') && !val.includes('..')) {
    return true;
  }
  try {
    const parsed = new URL(val);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export const avatarUrlSchema = z
  .string()
  .trim()
  .max(720_000, 'Uploaded image is too large (maximum 512 KB).')
  .optional()
  .nullable()
  .refine((val) => isValidAvatarValue(val), {
    message: 'Profile photo must be a valid PNG, JPEG, WebP, or GIF image (max 512 KB), or an HTTPS URL.',
  });

/**
 * Formats an avatar URL suitable for compact JWT claims (`picture`).
 * For locally uploaded data URIs, points to the server's public avatar endpoint so JWTs remain small.
 */
export function resolvePublicPictureClaim(
  avatarUrl: string | null | undefined,
  loomaUid: string,
  issuer: string
): string | null {
  if (!avatarUrl) return null;
  if (avatarUrl.startsWith('data:image/')) {
    return `${issuer.replace(/\/+$/, '')}/api/v1/avatars/${encodeURIComponent(loomaUid)}`;
  }
  return avatarUrl;
}
