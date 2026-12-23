import crypto from 'node:crypto';
import express from 'express';
import { z } from 'zod';
import {
  clearSessionCookie,
  requirePendingOrFullAuth,
  setSessionCookie,
} from '../middleware/auth.mjs';
import { decryptField, randomToken, sha256Hex } from '../security/crypto.mjs';
import { requireCsrf } from '../security/csrf.mjs';
import {
  hashPassword,
  validatePasswordPolicy,
  verifyDummyPassword,
  verifyPassword,
} from '../security/password.mjs';
import {
  hashRecoveryCode,
  verifyTotp,
} from '../security/totp.mjs';
import { safeRedirectPath } from '../security/validators.mjs';

const registerSchema = z
  .object({
    email: z.string().trim().email().max(254),
    displayName: z.string().trim().min(1).max(80),
    password: z.string().min(1).max(128),
    analyticsConsent: z.boolean().optional().default(false),
  })
  .strict();

const loginSchema = z
  .object({
    email: z.string().trim().email().max(254),
    password: z.string().min(1).max(128),
    next: z.string().max(300).optional(),
  })
  .strict();

const mfaVerifySchema = z
  .object({
    code: z.string().trim().min(6).max(20),
    useRecoveryCode: z.boolean().optional().default(false),
  })
  .strict();

const verifyEmailSchema = z
  .object({
    token: z.string().trim().min(20).max(200),
  })
  .strict();

const forgotPasswordSchema = z
  .object({
    email: z.string().trim().email().max(254),
  })
  .strict();

const resetPasswordSchema = z
  .object({
    token: z.string().trim().min(20).max(200),
    newPassword: z.string().min(1).max(128),
  })
  .strict();

function publicUser(user) {
  return {
    id: user.id,
    email: user.email,
    displayName: user.display_name,
    role: user.role,
    emailVerified: Boolean(user.email_verified ?? user.email_verified_at),
    mfaEnabled: Boolean(user.mfa_enabled),
    themePreference: user.theme_preference || 'system',
    analyticsConsent: Boolean(user.analytics_consent),
    consentUpdatedAt: user.consent_updated_at || null,
    createdAt: user.created_at,
  };
}

export function createAuthRouter({ db, config, sessions, rateLimiter, audit, mailer }) {
  const router = express.Router();

  const authRateLimit = rateLimiter.middleware({
    prefix: 'auth',
    limit: 25,
    windowMs: 15 * 60_000,
  });

  const verifyRateLimit = rateLimiter.middleware({
    prefix: 'auth_verify',
    limit: 20,
    windowMs: 15 * 60_000,
  });

  const strictRateLimit = rateLimiter.middleware({
    prefix: 'auth_strict',
    limit: 8,
    windowMs: 15 * 60_000,
  });

  // Current session + CSRF token
  router.get('/me', (req, res) => {
    if (!req.session || !req.user) {
      return res.json({ authenticated: false, mfaPending: false, user: null, csrfToken: null });
    }
    const mfaPending = req.user.mfa_enabled && !req.session.mfa_verified;
    return res.json({
      authenticated: !mfaPending,
      mfaPending,
      user: publicUser(req.user),
      csrfToken: req.session.csrf_token,
      sessionExpiresAt: req.session.expires_at,
    });
  });

  router.post('/register', authRateLimit, async (req, res) => {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Please check your registration details.' });
    }
    const email = parsed.data.email.toLowerCase();
    const policy = validatePasswordPolicy(parsed.data.password, email);
    if (!policy.valid) {
      return res.status(400).json({ error: policy.message });
    }

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      // Avoid account enumeration by returning a uniform success message
      audit({ eventType: 'auth.register.duplicate', outcome: 'failure', ip: req.ip });
      return res.status(201).json({
        message: 'If this address can be registered, a verification email has been sent.',
      });
    }

    const userId = crypto.randomUUID();
    const passwordHash = await hashPassword(parsed.data.password);
    const consentAt = new Date().toISOString();

    db.prepare(`
      INSERT INTO users (id, email, display_name, password_hash, role, analytics_consent, consent_updated_at)
      VALUES (?, ?, ?, ?, 'user', ?, ?)
    `).run(userId, email, parsed.data.displayName, passwordHash, parsed.data.analyticsConsent ? 1 : 0, consentAt);

    // Seed a single calm default project for the new user
    db.prepare('INSERT INTO projects (id, user_id, name, color_key) VALUES (?, ?, ?, ?)').run(
      crypto.randomUUID(),
      userId,
      'Personal',
      'moss'
    );

    const rawVerifyToken = randomToken(32);
    const expiresAt = new Date(Date.now() + 24 * 3_600_000).toISOString();
    db.prepare(`
      INSERT INTO action_tokens (id, user_id, purpose, token_hash, expires_at)
      VALUES (?, ?, 'verify_email', ?, ?)
    `).run(crypto.randomUUID(), userId, sha256Hex(rawVerifyToken), expiresAt);

    mailer.sendVerificationEmail({ to: email, token: rawVerifyToken });
    audit({ actorUserId: userId, eventType: 'auth.register', outcome: 'success', ip: req.ip });

    return res.status(201).json({
      message: 'If this address can be registered, a verification email has been sent.',
    });
  });

  router.post('/login', authRateLimit, async (req, res) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Enter a valid email and password.' });
    }
    const email = parsed.data.email.toLowerCase();
    const accountLimit = rateLimiter.checkAndIncrement(
      `login_acct:${sha256Hex(email).slice(0, 16)}`,
      config.lockoutMaxAttempts * 2,
      config.lockoutWindowMs
    );
    if (!accountLimit.allowed) {
      audit({ eventType: 'auth.login.rate_limited', outcome: 'denied', ip: req.ip });
      return res.status(429).json({
        error: 'Too many login attempts for this account. Please wait before trying again.',
      });
    }

    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!user) {
      await verifyDummyPassword(parsed.data.password);
      audit({ eventType: 'auth.login.failed', outcome: 'failure', ip: req.ip, metadata: { reason: 'unknown' } });
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const nowMs = Date.now();
    if (user.locked_until && Date.parse(user.locked_until) > nowMs) {
      await verifyDummyPassword(parsed.data.password);
      audit({ actorUserId: user.id, eventType: 'auth.login.locked', outcome: 'denied', ip: req.ip });
      return res.status(423).json({
        error: 'Account temporarily locked due to repeated failed attempts. Try again later.',
      });
    }

    const valid = await verifyPassword(user.password_hash, parsed.data.password);
    if (!valid) {
      const nextAttempts = user.failed_login_attempts + 1;
      let lockedUntil = null;
      if (nextAttempts >= config.lockoutMaxAttempts) {
        lockedUntil = new Date(nowMs + config.lockoutDurationMs).toISOString();
      }
      db.prepare(`
        UPDATE users SET failed_login_attempts = ?, locked_until = ?, updated_at = datetime('now')
        WHERE id = ?
      `).run(nextAttempts >= config.lockoutMaxAttempts ? 0 : nextAttempts, lockedUntil, user.id);

      audit({
        actorUserId: user.id,
        eventType: lockedUntil ? 'auth.account_locked' : 'auth.login.failed',
        outcome: 'failure',
        ip: req.ip,
        metadata: { attempt: nextAttempts },
      });
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    db.prepare(`
      UPDATE users SET failed_login_attempts = 0, locked_until = NULL, updated_at = datetime('now')
      WHERE id = ?
    `).run(user.id);
    rateLimiter.reset(`login_acct:${sha256Hex(email).slice(0, 16)}`);

    // Rotate any existing session before issuing a fresh one
    if (req.session) {
      sessions.destroySession(req.session.id);
    }

    const mfaPending = user.mfa_enabled === 1;
    const session = sessions.createSession({ userId: user.id, mfaVerified: !mfaPending, req });
    setSessionCookie(res, config, session.rawToken);

    audit({
      actorUserId: user.id,
      eventType: mfaPending ? 'auth.login.mfa_pending' : 'auth.login.success',
      outcome: 'success',
      ip: req.ip,
    });

    const redirectTo = mfaPending ? '/mfa' : safeRedirectPath(parsed.data.next, '/app');
    return res.json({
      mfaRequired: mfaPending,
      redirectTo,
      csrfToken: session.csrfToken,
      user: publicUser(user),
    });
  });

  router.post('/mfa/verify', strictRateLimit, requirePendingOrFullAuth, requireCsrf, (req, res) => {
    const parsed = mfaVerifySchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Enter a valid 6-digit code or recovery code.' });
    }
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    if (!user || user.mfa_enabled !== 1 || !user.mfa_secret_enc) {
      return res.status(400).json({ error: 'Multi-factor authentication is not enabled for this account.' });
    }

    let verified = false;
    if (parsed.data.useRecoveryCode) {
      const codeHash = hashRecoveryCode(parsed.data.code, config.pepperKey);
      const row = db
        .prepare('SELECT id FROM mfa_recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL')
        .get(user.id, codeHash);
      if (row) {
        db.prepare("UPDATE mfa_recovery_codes SET used_at = datetime('now') WHERE id = ?").run(row.id);
        verified = true;
        audit({ actorUserId: user.id, eventType: 'auth.mfa.recovery_used', outcome: 'success', ip: req.ip });
      }
    } else {
      const secret = decryptField(user.mfa_secret_enc, config.encryptionKey);
      const result = verifyTotp(secret, parsed.data.code, user.mfa_last_step);
      if (result.valid) {
        db.prepare("UPDATE users SET mfa_last_step = ?, updated_at = datetime('now') WHERE id = ?").run(
          result.step,
          user.id
        );
        verified = true;
        audit({ actorUserId: user.id, eventType: 'auth.mfa.verified', outcome: 'success', ip: req.ip });
      }
    }

    if (!verified) {
      audit({ actorUserId: user.id, eventType: 'auth.mfa.failed', outcome: 'failure', ip: req.ip });
      return res.status(401).json({ error: 'Invalid or already used verification code.' });
    }

    // Rotate session ID on privilege elevation (MFA completion)
    sessions.destroySession(req.session.id);
    const fresh = sessions.createSession({ userId: user.id, mfaVerified: true, req });
    setSessionCookie(res, config, fresh.rawToken);

    return res.json({
      verified: true,
      redirectTo: user.role === 'admin' ? '/admin' : '/app',
      csrfToken: fresh.csrfToken,
      user: publicUser(user),
    });
  });

  router.post('/logout', requirePendingOrFullAuth, requireCsrf, (req, res) => {
    const actorUserId = req.user.id;
    sessions.destroySession(req.session.id);
    clearSessionCookie(res, config);
    audit({ actorUserId, eventType: 'auth.logout', outcome: 'success', ip: req.ip });
    return res.json({ loggedOut: true });
  });

  router.post('/verify-email', verifyRateLimit, (req, res) => {
    const parsed = verifyEmailSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid verification token.' });
    }
    const tokenHash = sha256Hex(parsed.data.token);
    const row = db
      .prepare(`
        SELECT * FROM action_tokens
        WHERE token_hash = ? AND purpose = 'verify_email' AND used_at IS NULL
      `)
      .get(tokenHash);

    if (!row || Date.parse(row.expires_at) <= Date.now()) {
      return res.status(400).json({ error: 'Verification link is invalid or has expired.' });
    }

    db.exec('BEGIN IMMEDIATE;');
    try {
      db.prepare("UPDATE action_tokens SET used_at = datetime('now') WHERE id = ?").run(row.id);
      db.prepare("UPDATE users SET email_verified_at = datetime('now'), updated_at = datetime('now') WHERE id = ?").run(
        row.user_id
      );
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }

    audit({ actorUserId: row.user_id, eventType: 'auth.email_verified', outcome: 'success', ip: req.ip });
    return res.json({ verified: true, message: 'Your email address has been verified.' });
  });

  router.post('/forgot-password', strictRateLimit, (req, res) => {
    const parsed = forgotPasswordSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Enter a valid email address.' });
    }
    const email = parsed.data.email.toLowerCase();
    const user = db.prepare('SELECT id, email FROM users WHERE email = ?').get(email);
    if (user) {
      // Invalidate any prior unused reset tokens for this account
      db.prepare("UPDATE action_tokens SET used_at = datetime('now') WHERE user_id = ? AND purpose = 'password_reset' AND used_at IS NULL").run(
        user.id
      );
      const rawToken = randomToken(32);
      const expiresAt = new Date(Date.now() + 30 * 60_000).toISOString();
      db.prepare(`
        INSERT INTO action_tokens (id, user_id, purpose, token_hash, expires_at)
        VALUES (?, ?, 'password_reset', ?, ?)
      `).run(crypto.randomUUID(), user.id, sha256Hex(rawToken), expiresAt);
      mailer.sendPasswordResetEmail({ to: user.email, token: rawToken });
      audit({ actorUserId: user.id, eventType: 'auth.password_reset.requested', outcome: 'success', ip: req.ip });
    } else {
      audit({ eventType: 'auth.password_reset.unknown', outcome: 'failure', ip: req.ip });
    }
    // Always return uniform message to prevent account enumeration
    return res.json({
      message: 'If an account matches that email, a password reset link has been sent.',
    });
  });

  router.post('/reset-password', strictRateLimit, async (req, res) => {
    const parsed = resetPasswordSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Provide a valid reset token and new password.' });
    }
    const tokenHash = sha256Hex(parsed.data.token);
    const row = db
      .prepare(`
        SELECT t.*, u.email FROM action_tokens t
        JOIN users u ON u.id = t.user_id
        WHERE t.token_hash = ? AND t.purpose = 'password_reset' AND t.used_at IS NULL
      `)
      .get(tokenHash);

    if (!row || Date.parse(row.expires_at) <= Date.now()) {
      return res.status(400).json({ error: 'Password reset link is invalid or has expired.' });
    }

    const policy = validatePasswordPolicy(parsed.data.newPassword, row.email);
    if (!policy.valid) {
      return res.status(400).json({ error: policy.message });
    }

    const newHash = await hashPassword(parsed.data.newPassword);
    db.exec('BEGIN IMMEDIATE;');
    try {
      db.prepare("UPDATE action_tokens SET used_at = datetime('now') WHERE id = ?").run(row.id);
      db.prepare(`
        UPDATE users
        SET password_hash = ?, password_changed_at = datetime('now'), failed_login_attempts = 0, locked_until = NULL, updated_at = datetime('now')
        WHERE id = ?
      `).run(newHash, row.user_id);
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }

    // Revoke all active sessions on password reset
    sessions.destroyAllForUser(row.user_id);
    clearSessionCookie(res, config);
    audit({ actorUserId: row.user_id, eventType: 'auth.password_reset.completed', outcome: 'success', ip: req.ip });

    return res.json({ message: 'Password updated. Sign in with your new password.' });
  });

  return router;
}
