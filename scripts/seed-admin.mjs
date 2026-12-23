import crypto from 'node:crypto';
import { createConfig } from '../server/config.mjs';
import { openDatabase } from '../server/db/index.mjs';
import { hashPassword, validatePasswordPolicy } from '../server/security/password.mjs';

const email = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const displayName = (process.env.ADMIN_NAME || 'Administrator').trim();
const password = process.env.ADMIN_PASSWORD || '';

if (!email || !password) {
  console.error('Usage: Set ADMIN_EMAIL and ADMIN_PASSWORD environment variables (and optionally ADMIN_NAME).');
  console.error('Never hardcode administrator passwords inside source files.');
  process.exit(1);
}

const policy = validatePasswordPolicy(password, email);
if (!policy.valid) {
  console.error(`ADMIN_PASSWORD rejected: ${policy.message}`);
  process.exit(1);
}

const config = createConfig();
const db = openDatabase(config.databasePath);
try {
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  const passwordHash = await hashPassword(password);
  if (existing) {
    db.prepare(
      `UPDATE users SET role = 'admin', password_hash = ?, email_verified_at = COALESCE(email_verified_at, datetime('now')), updated_at = datetime('now') WHERE id = ?`
    ).run(passwordHash, existing.id);
    console.log('Existing account promoted to admin and password rotated. MFA must be enrolled on first sign-in.');
  } else {
    db.prepare(`
      INSERT INTO users (id, email, display_name, password_hash, role, email_verified_at)
      VALUES (?, ?, ?, ?, 'admin', datetime('now'))
    `).run(crypto.randomUUID(), email, displayName.slice(0, 80), passwordHash);
    console.log('Admin account created. Enroll TOTP MFA in Settings before accessing /admin.');
  }
} finally {
  db.close();
}
