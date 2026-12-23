import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, '..');

function loadDotEnv() {
  const envPath = path.join(ROOT_DIR, '.env');
  if (!fs.existsSync(envPath)) return;
  const content = fs.readFileSync(envPath, 'utf8');
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIndex = line.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = line.slice(0, eqIndex).trim();
    let value = line.slice(eqIndex + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    if (!Object.prototype.hasOwnProperty.call(process.env, key)) {
      process.env[key] = value;
    }
  }
}

function parseHexKey(name, raw, { required, devFallbackFile }) {
  if (raw && /^[0-9a-fA-F]{64}$/.test(raw.trim())) {
    return Buffer.from(raw.trim(), 'hex');
  }
  if (required) {
    throw new Error(`Missing or invalid ${name}. Expected a 64-character hex string (32 bytes).`);
  }
  if (raw && raw.trim().length > 0) {
    throw new Error(`Invalid ${name}. Expected a 64-character hex string (32 bytes).`);
  }
  // In development/test only, persist an ephemeral key outside public/ so encrypted fields survive restarts
  if (devFallbackFile) {
    const dir = path.dirname(devFallbackFile);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (fs.existsSync(devFallbackFile)) {
      const saved = fs.readFileSync(devFallbackFile, 'utf8').trim();
      if (/^[0-9a-fA-F]{64}$/.test(saved)) {
        return Buffer.from(saved, 'hex');
      }
    }
    const generated = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(devFallbackFile, generated, { mode: 0o600 });
    return Buffer.from(generated, 'hex');
  }
  return crypto.randomBytes(32);
}

function parsePositiveInt(raw, fallback, min, max) {
  const n = Number.parseInt(String(raw ?? ''), 10);
  if (!Number.isFinite(n) || n < min || n > max) return fallback;
  return n;
}

export function createConfig(overrides = {}) {
  loadDotEnv();
  const env = { ...process.env, ...overrides };
  const nodeEnv = env.NODE_ENV || 'development';
  const isProduction = nodeEnv === 'production';
  const isTest = nodeEnv === 'test';

  const port = parsePositiveInt(env.PORT, 3000, 1, 65535);
  const host = env.HOST || '127.0.0.1';
  const appOrigin = (env.APP_ORIGIN || `http://${host}:${port}`).replace(/\/+$/, '');
  const allowedOrigins = (env.ALLOWED_ORIGINS || `${appOrigin},http://localhost:${port},http://127.0.0.1:${port}`)
    .split(',')
    .map((s) => s.trim().replace(/\/+$/, ''))
    .filter(Boolean);

  if (isProduction) {
    if (!appOrigin.startsWith('https://')) {
      throw new Error('In production, APP_ORIGIN must use https://');
    }
  }

  const dataDir = path.resolve(ROOT_DIR, 'data');
  const devKeysDir = path.join(dataDir, '.dev-keys');

  const encryptionKey = parseHexKey('ENCRYPTION_KEY', env.ENCRYPTION_KEY, {
    required: isProduction,
    devFallbackFile: isTest ? null : path.join(devKeysDir, 'encryption.key'),
  });
  const pepperKey = parseHexKey('PEPPER_KEY', env.PEPPER_KEY, {
    required: isProduction,
    devFallbackFile: isTest ? null : path.join(devKeysDir, 'pepper.key'),
  });

  const forceSecureCookies = env.FORCE_SECURE_COOKIES === 'true' || isProduction;
  const cookieName = forceSecureCookies ? '__Host-daybook_sid' : 'daybook_sid';

  const databasePath = path.resolve(ROOT_DIR, env.DATABASE_PATH || './data/daybook.db');
  const uploadDir = path.resolve(ROOT_DIR, env.UPLOAD_DIR || './data/uploads');
  const backupDir = path.resolve(ROOT_DIR, env.BACKUP_DIR || './data/backups');
  const mailOutboxDir = path.resolve(ROOT_DIR, env.MAIL_OUTBOX_DIR || './data/outbox');

  // Ensure storage directories can never be placed under public/
  const publicDir = path.join(ROOT_DIR, 'public');
  for (const [label, dirPath] of [
    ['DATABASE_PATH', databasePath],
    ['UPLOAD_DIR', uploadDir],
    ['BACKUP_DIR', backupDir],
    ['MAIL_OUTBOX_DIR', mailOutboxDir],
  ]) {
    if (dirPath === publicDir || dirPath.startsWith(publicDir + path.sep)) {
      throw new Error(`${label} must reside outside the public/ directory.`);
    }
  }

  return Object.freeze({
    nodeEnv,
    isProduction,
    isTest,
    port,
    host,
    appOrigin,
    allowedOrigins: Object.freeze(allowedOrigins),
    encryptionKey,
    pepperKey,
    forceSecureCookies,
    cookieName,
    trustProxy: env.TRUST_PROXY === 'true',
    databasePath,
    uploadDir,
    backupDir,
    mailOutboxDir,
    publicDir,
    sessionIdleMs: parsePositiveInt(env.SESSION_IDLE_MINUTES, 30, 5, 240) * 60_000,
    sessionAbsoluteMs: parsePositiveInt(env.SESSION_ABSOLUTE_HOURS, 12, 1, 168) * 3_600_000,
    lockoutMaxAttempts: parsePositiveInt(env.LOCKOUT_MAX_ATTEMPTS, 5, 3, 20),
    lockoutWindowMs: parsePositiveInt(env.LOCKOUT_WINDOW_MINUTES, 15, 1, 120) * 60_000,
    lockoutDurationMs: parsePositiveInt(env.LOCKOUT_DURATION_MINUTES, 15, 1, 120) * 60_000,
    maxUploadBytes: 2 * 1024 * 1024, // 2 MB
    maxAttachmentsPerTask: 5,
    smtp: Object.freeze({
      host: env.SMTP_HOST || '',
      port: parsePositiveInt(env.SMTP_PORT, 587, 1, 65535),
      user: env.SMTP_USER || '',
      pass: env.SMTP_PASS || '',
      from: env.SMTP_FROM || 'no-reply@example.com',
    }),
  });
}
