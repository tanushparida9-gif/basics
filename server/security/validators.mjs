import net from 'node:net';
import path from 'node:path';

/**
 * Open-redirect guard: permits only single-leading-slash relative paths.
 */
export function safeRedirectPath(candidate, fallback = '/app') {
  if (typeof candidate !== 'string') return fallback;
  const trimmed = candidate.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.includes('\\')) {
    return fallback;
  }
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    return fallback;
  }
  try {
    const parsed = new URL(trimmed, 'http://daybook.invalid');
    if (parsed.origin !== 'http://daybook.invalid') return fallback;
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return fallback;
  }
}

/**
 * Checks whether an IPv4/IPv6 literal falls into private, loopback, link-local, or reserved ranges.
 * Used as defense-in-depth for SSRF prevention.
 */
export function isPrivateOrReservedIp(host) {
  const clean = String(host || '').replace(/^\[|\]$/g, '').toLowerCase();
  if (clean === 'localhost' || clean.endsWith('.localhost') || clean.endsWith('.local')) {
    return true;
  }
  const ipVersion = net.isIP(clean);
  if (ipVersion === 4) {
    const parts = clean.split('.').map((n) => Number.parseInt(n, 10));
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // link-local & cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast/reserved
    return false;
  }
  if (ipVersion === 6) {
    if (clean === '::' || clean === '::1') return true;
    if (clean.startsWith('fc') || clean.startsWith('fd')) return true; // unique local
    if (clean.startsWith('fe8') || clean.startsWith('fe9') || clean.startsWith('fea') || clean.startsWith('feb')) {
      return true; // link-local
    }
    if (clean.startsWith('::ffff:')) {
      return isPrivateOrReservedIp(clean.slice(7));
    }
    return false;
  }
  return false;
}

/**
 * Validates external task reference URLs.
 * Only permits http: or https: schemes with no embedded credentials, no control chars, and no private/metadata hosts.
 */
export function validateSafeExternalUrl(raw) {
  if (raw === null || raw === undefined || raw === '') return null;
  if (typeof raw !== 'string') return { error: 'URL must be a string' };
  const trimmed = raw.trim();
  if (trimmed === '') return null;
  if (trimmed.length > 1000) return { error: 'URL is too long' };
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) return { error: 'URL contains invalid characters' };
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { error: 'Invalid URL format' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { error: 'Only http and https URLs are allowed' };
  }
  if (parsed.username || parsed.password) {
    return { error: 'URLs with embedded credentials are not allowed' };
  }
  if (isPrivateOrReservedIp(parsed.hostname)) {
    return { error: 'Private or loopback network URLs are not allowed' };
  }
  return { url: parsed.toString() };
}

/**
 * Neutralizes spreadsheet formula injection (CSV injection) before quoting.
 */
export function sanitizeCsvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

/**
 * Sanitizes an attachment filename for safe display and Content-Disposition headers.
 */
export function sanitizeDisplayFilename(raw) {
  const base = path.basename(String(raw || 'file'));
  const cleaned = base
    .replace(/[\u0000-\u001f\u007f"\\/:*?<>|]/g, '_')
    .replace(/\.{2,}/g, '.')
    .trim()
    .slice(0, 120);
  return cleaned || 'attachment';
}

const ALLOWED_EXTENSIONS = new Map([
  ['.png', { mime: 'image/png', match: (buf) => buf.length >= 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) }],
  ['.jpg', { mime: 'image/jpeg', match: (buf) => buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff }],
  ['.jpeg', { mime: 'image/jpeg', match: (buf) => buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff }],
  ['.webp', { mime: 'image/webp', match: (buf) => buf.length >= 12 && buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WEBP' }],
  ['.pdf', { mime: 'application/pdf', match: (buf) => buf.length >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-' }],
  ['.txt', {
    mime: 'text/plain; charset=utf-8',
    match: (buf) => {
      if (buf.length === 0) return false;
      // Reject binary NUL bytes and HTML/SVG tags masquerading as text
      if (buf.includes(0x00)) return false;
      const sample = buf.subarray(0, Math.min(buf.length, 4096)).toString('utf8').toLowerCase();
      if (sample.includes('<script') || sample.includes('<svg') || sample.includes('<!doctype html') || sample.includes('<html')) {
        return false;
      }
      return true;
    },
  }],
]);

/**
 * Validates file extension AND magic-byte signature. Rejects SVG, HTML, executables, etc.
 */
export function validateUploadedFile(originalName, buffer) {
  const safeName = sanitizeDisplayFilename(originalName);
  const ext = path.extname(safeName).toLowerCase();
  const rule = ALLOWED_EXTENSIONS.get(ext);
  if (!rule) {
    return { valid: false, error: 'Unsupported file type. Allowed: PNG, JPG, WEBP, PDF, TXT.' };
  }
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
    return { valid: false, error: 'File is empty.' };
  }
  if (!rule.match(buffer)) {
    return { valid: false, error: 'File contents do not match the declared file type.' };
  }
  return { valid: true, safeName, ext, mime: rule.mime };
}

/**
 * Resolves a storage name inside uploadDir and verifies zero path traversal.
 */
export function resolveSafeStoragePath(uploadDir, storageName) {
  if (!/^[0-9a-f-]{36}\.(png|jpg|jpeg|webp|pdf|txt)$/.test(String(storageName || ''))) {
    throw new Error('Invalid storage filename');
  }
  const root = path.resolve(uploadDir);
  const target = path.resolve(root, storageName);
  if (!target.startsWith(root + path.sep)) {
    throw new Error('Path traversal attempt blocked');
  }
  return target;
}

export function isValidDateString(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(value || ''))) return false;
  const [y, m, d] = value.split('-').map((n) => Number.parseInt(n, 10));
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}
