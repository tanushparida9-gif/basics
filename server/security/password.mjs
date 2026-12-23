import { hash, verify } from '@node-rs/argon2';

// OWASP-aligned Argon2id parameters
const ARGON2_OPTIONS = Object.freeze({
  algorithm: 2, // Argon2id
  memoryCost: 19456, // 19 MiB
  timeCost: 2,
  parallelism: 1,
});

const COMMON_PASSWORDS = new Set([
  'password1234',
  'password12345',
  '123456789012',
  'qwerty123456',
  'letmein12345',
  'welcome12345',
  'admin1234567',
  'daybook12345',
  'iloveyou1234',
  'monkey123456',
  'football1234',
  'dragon123456',
  'baseball1234',
  'master123456',
  'sunshine1234',
  'princess1234',
  'shadow123456',
  'trustno11234',
  'passw0rd1234',
  'abc123456789',
]);

// Pre-computed dummy hash for timing-equalized login checks when user does not exist
let dummyHashPromise = null;

export function validatePasswordPolicy(password, email = '') {
  if (typeof password !== 'string') {
    return { valid: false, message: 'Password must be text.' };
  }
  if (password.length < 12) {
    return { valid: false, message: 'Use at least 12 characters.' };
  }
  if (password.length > 128) {
    return { valid: false, message: 'Password must be 128 characters or fewer.' };
  }
  const lower = password.toLowerCase();
  if (COMMON_PASSWORDS.has(lower)) {
    return { valid: false, message: 'Choose a less predictable password.' };
  }
  const emailLocal = String(email || '').split('@')[0].toLowerCase();
  if (emailLocal && emailLocal.length >= 4 && lower.includes(emailLocal)) {
    return { valid: false, message: 'Password cannot contain your email name.' };
  }
  const classes = [
    /[a-z]/.test(password),
    /[A-Z]/.test(password),
    /\d/.test(password),
    /[^A-Za-z0-9]/.test(password),
  ].filter(Boolean).length;

  // Require 3+ character classes OR a longer passphrase (16+ chars with 2+ classes)
  if (classes < 3 && !(password.length >= 16 && classes >= 2)) {
    return {
      valid: false,
      message: 'Mix at least three of: lowercase, uppercase, numbers, and symbols (or use a 16+ character passphrase).',
    };
  }
  return { valid: true };
}

export async function hashPassword(password) {
  return hash(password, ARGON2_OPTIONS);
}

export async function verifyPassword(passwordHash, password) {
  if (!passwordHash || typeof password !== 'string' || password.length > 128) {
    return false;
  }
  try {
    return await verify(passwordHash, password);
  } catch {
    return false;
  }
}

export async function verifyDummyPassword(password) {
  if (!dummyHashPromise) {
    dummyHashPromise = hash('DaybookDummyTimingGuard!2026', ARGON2_OPTIONS);
  }
  const dummyHash = await dummyHashPromise;
  try {
    await verify(dummyHash, typeof password === 'string' ? password.slice(0, 128) : '');
  } catch {
    // ignore
  }
  return false;
}
