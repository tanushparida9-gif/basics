import crypto from 'node:crypto';
import { hashIp, randomToken, sha256Hex } from '../security/crypto.mjs';

export function parseCookies(cookieHeader) {
  const result = {};
  if (!cookieHeader) return result;
  for (const part of String(cookieHeader).split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      result[key] = decodeURIComponent(val);
    } catch {
      result[key] = val;
    }
  }
  return result;
}

export function setSessionCookie(res, config, rawToken) {
  const maxAgeSec = Math.floor(config.sessionAbsoluteMs / 1000);
  const parts = [
    `${config.cookieName}=${encodeURIComponent(rawToken)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAgeSec}`,
  ];
  if (config.forceSecureCookies) {
    parts.push('Secure');
  }
  res.append('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(res, config) {
  const parts = [
    `${config.cookieName}=`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    'Max-Age=0',
  ];
  if (config.forceSecureCookies) {
    parts.push('Secure');
  }
  res.append('Set-Cookie', parts.join('; '));
}

export function createSessionService(db, config) {
  const insertStmt = db.prepare(`
    INSERT INTO sessions (id, user_id, token_hash, csrf_token, mfa_verified, user_agent, ip_hash, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const findByTokenHashStmt = db.prepare(`
    SELECT s.*, u.email, u.display_name, u.role, u.email_verified_at, u.mfa_enabled,
           u.theme_preference, u.analytics_consent, u.consent_updated_at, u.locked_until, u.created_at AS user_created_at
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
  `);
  const touchStmt = db.prepare('UPDATE sessions SET last_seen_at = ? WHERE id = ?');
  const deleteByIdStmt = db.prepare('DELETE FROM sessions WHERE id = ?');
  const deleteAllForUserStmt = db.prepare('DELETE FROM sessions WHERE user_id = ?');
  const deleteOthersForUserStmt = db.prepare('DELETE FROM sessions WHERE user_id = ? AND id != ?');
  const cleanupExpiredStmt = db.prepare('DELETE FROM sessions WHERE expires_at <= ?');

  function createSession({ userId, mfaVerified, req }) {
    const rawToken = randomToken(32);
    const tokenHash = sha256Hex(rawToken);
    const csrfToken = randomToken(24);
    const id = crypto.randomUUID();
    const now = new Date();
    const expiresAt = new Date(now.getTime() + config.sessionAbsoluteMs).toISOString();
    const userAgent = String(req.get('user-agent') || '').slice(0, 200);
    const ipHashed = hashIp(req.ip, config.pepperKey);

    insertStmt.run(id, userId, tokenHash, csrfToken, mfaVerified ? 1 : 0, userAgent, ipHashed, expiresAt);
    return { id, rawToken, csrfToken, expiresAt };
  }

  function destroySession(id) {
    if (id) deleteByIdStmt.run(id);
  }

  function destroyAllForUser(userId) {
    deleteAllForUserStmt.run(userId);
  }

  function destroyOthersForUser(userId, keepSessionId) {
    deleteOthersForUserStmt.run(userId, keepSessionId);
  }

  function attachSession(req, res, next) {
    const nowMs = Date.now();
    // Opportunistic expired session purge
    if (Math.random() < 0.05) {
      cleanupExpiredStmt.run(new Date(nowMs).toISOString());
    }

    const cookies = parseCookies(req.headers.cookie);
    const rawToken = cookies[config.cookieName];
    if (!rawToken || rawToken.length < 20 || rawToken.length > 200) {
      return next();
    }

    const tokenHash = sha256Hex(rawToken);
    const row = findByTokenHashStmt.get(tokenHash);
    if (!row) {
      return next();
    }

    const expiresMs = Date.parse(row.expires_at);
    const lastSeenMs = Date.parse(row.last_seen_at.includes('T') ? row.last_seen_at : `${row.last_seen_at.replace(' ', 'T')}Z`);
    const isLocked = row.locked_until && Date.parse(row.locked_until) > nowMs;

    if (Number.isNaN(expiresMs) || expiresMs <= nowMs || (!Number.isNaN(lastSeenMs) && nowMs - lastSeenMs > config.sessionIdleMs) || isLocked) {
      deleteByIdStmt.run(row.id);
      clearSessionCookie(res, config);
      return next();
    }

    // Update last_seen_at at most once per minute to reduce write churn
    if (Number.isNaN(lastSeenMs) || nowMs - lastSeenMs > 60_000) {
      touchStmt.run(new Date(nowMs).toISOString(), row.id);
    }

    req.session = {
      id: row.id,
      user_id: row.user_id,
      csrf_token: row.csrf_token,
      mfa_verified: row.mfa_verified === 1,
      expires_at: row.expires_at,
    };
    req.user = {
      id: row.user_id,
      email: row.email,
      display_name: row.display_name,
      role: row.role,
      email_verified: Boolean(row.email_verified_at),
      mfa_enabled: row.mfa_enabled === 1,
      theme_preference: row.theme_preference,
      analytics_consent: row.analytics_consent === 1,
      consent_updated_at: row.consent_updated_at,
      created_at: row.user_created_at,
    };

    return next();
  }

  return {
    createSession,
    destroySession,
    destroyAllForUser,
    destroyOthersForUser,
    attachSession,
  };
}

export function requireAuth(req, res, next) {
  if (!req.session || !req.user) {
    return res.status(401).json({ error: 'Authentication required.' });
  }
  if (req.user.mfa_enabled && !req.session.mfa_verified) {
    return res.status(403).json({ error: 'Multi-factor verification required.', code: 'MFA_REQUIRED' });
  }
  return next();
}

export function requirePendingOrFullAuth(req, res, next) {
  if (!req.session || !req.user) {
    return res.status(401).json({ error: 'Authentication required.' });
  }
  return next();
}

/**
 * Strict admin guard: requires authenticated user, role === 'admin', AND active MFA verification.
 */
export function requireAdmin(req, res, next) {
  if (!req.session || !req.user) {
    return res.status(401).json({ error: 'Authentication required.' });
  }
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Administrator access required.' });
  }
  if (!req.user.mfa_enabled || !req.session.mfa_verified) {
    return res.status(403).json({
      error: 'Administrators must enable and verify multi-factor authentication to access admin controls.',
      code: 'ADMIN_MFA_REQUIRED',
    });
  }
  return next();
}
