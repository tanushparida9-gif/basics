import crypto from 'node:crypto';
import { hashIp } from './crypto.mjs';

const REDACTED_KEYS = new Set([
  'password',
  'password_hash',
  'newPassword',
  'currentPassword',
  'token',
  'token_hash',
  'secret',
  'mfa_secret',
  'mfa_secret_enc',
  'recoveryCode',
  'code',
  'authorization',
  'cookie',
  'notes',
  'notes_enc',
]);

function redactMetadata(value, depth = 0) {
  if (depth > 3 || value === null || value === undefined) return value;
  if (typeof value === 'string') return value.slice(0, 200);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) return value.slice(0, 20).map((item) => redactMetadata(item, depth + 1));
  if (typeof value === 'object') {
    const clean = {};
    for (const [k, v] of Object.entries(value)) {
      if (REDACTED_KEYS.has(k) || REDACTED_KEYS.has(k.toLowerCase())) {
        clean[k] = '[REDACTED]';
      } else {
        clean[k] = redactMetadata(v, depth + 1);
      }
    }
    return clean;
  }
  return String(value).slice(0, 100);
}

export function createAuditLogger(db, config) {
  const insertStmt = db.prepare(`
    INSERT INTO audit_logs (id, actor_user_id, target_user_id, event_type, outcome, ip_hash, metadata_json)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);

  return function logAudit({ actorUserId = null, targetUserId = null, eventType, outcome = 'success', ip = '', metadata = {} }) {
    try {
      const id = crypto.randomUUID();
      const ipHashed = hashIp(ip, config.pepperKey);
      const safeMeta = JSON.stringify(redactMetadata(metadata));
      insertStmt.run(id, actorUserId, targetUserId, String(eventType).slice(0, 80), outcome, ipHashed, safeMeta);
    } catch {
      // Never crash request handling on audit write failure, but avoid leaking secrets to stdout
      console.error('Audit log write failed for event');
    }
  };
}
