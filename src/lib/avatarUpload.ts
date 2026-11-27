const ALLOWED_MIME_TYPES = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif']);
const MAX_INPUT_FILE_BYTES = 8 * 1024 * 1024; // 8 MB raw file before client-side resize
const TARGET_DIMENSION = 384; // Square-bounded 384x384 high-DPI avatar

export function isRenderableAvatar(url: string | null | undefined): url is string {
  if (!url) return false;
  if (url.startsWith('/src/assets/')) return true;
  if (url.startsWith('https://')) return true;
  if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(url)) return true;
  return false;
}

/**
 * Reads a user-selected local image file, validates its type/size, center-crops & resizes
 * to a compact 384x384 raster data URI (WebP or JPEG) ready for persistent profile storage.
 */
export async function processLocalImageFile(file: File): Promise<string> {
  if (!ALLOWED_MIME_TYPES.has(file.type)) {
    throw new Error('Please choose a PNG, JPEG, WebP, or GIF image file.');
  }
  if (file.size > MAX_INPUT_FILE_BYTES) {
    throw new Error('Image file must be smaller than 8 MB.');
  }

  const rawDataUrl = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') resolve(reader.result);
      else reject(new Error('Could not read the selected image file.'));
    };
    reader.onerror = () => reject(new Error('Could not read the selected image file.'));
    reader.readAsDataURL(file);
  });

  // Preserve small PNG/GIF/WebP/JPEG directly if already compact (< 180 KB) and GIF animated
  if (file.type === 'image/gif' && file.size <= 350 * 1024) {
    return rawDataUrl;
  }

  const img = await new Promise<HTMLImageElement>((resolve, reject) => {
    const el = new Image();
    el.onload = () => resolve(el);
    el.onerror = () => reject(new Error('Selected file is not a valid image.'));
    el.src = rawDataUrl;
  });

  const srcWidth = img.naturalWidth || img.width;
  const srcHeight = img.naturalHeight || img.height;
  if (!srcWidth || !srcHeight) {
    throw new Error('Selected image has invalid dimensions.');
  }

  const side = Math.min(srcWidth, srcHeight);
  const sx = Math.floor((srcWidth - side) / 2);
  const sy = Math.floor((srcHeight - side) / 2);
  const outSize = Math.min(TARGET_DIMENSION, side);

  const canvas = document.createElement('canvas');
  canvas.width = outSize;
  canvas.height = outSize;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('Image processing is not supported in this browser.');
  }

  ctx.imageSmoothingEnabled = true;
  ctx.imageSmoothingQuality = 'high';
  ctx.drawImage(img, sx, sy, side, side, 0, 0, outSize, outSize);

  // Prefer WebP for compact crisp avatars, fall back to JPEG
  let encoded = canvas.toDataURL('image/webp', 0.86);
  if (!encoded.startsWith('data:image/webp')) {
    encoded = canvas.toDataURL('image/jpeg', 0.88);
  }
  if (encoded.length > 680_000) {
    encoded = canvas.toDataURL('image/jpeg', 0.75);
  }
  return encoded;
}
