import crypto from 'node:crypto';
import fs from 'node:fs';
import express from 'express';
import QRCode from 'qrcode';
import { z } from 'zod';
import { clearSessionCookie, requireAuth, setSessionCookie } from '../middleware/auth.mjs';
import { decryptField, encryptField } from '../security/crypto.mjs';
import { requireCsrf } from '../security/csrf.mjs';
import {
  hashPassword,
  validatePasswordPolicy,
  verifyPassword,
} from '../security/password.mjs';
import {
  buildOtpAuthUri,
  generateRecoveryCodes,
  generateTotpSecret,
  hashRecoveryCode,
  verifyTotp,
} from '../security/totp.mjs';
import { resolveSafeStoragePath } from '../security/validators.mjs';

const profileSchema = z
  .object({
    displayName: z.string().trim().min(1).max(80).optional(),
    themePreference: z.enum(['system', 'light', 'dark']).optional(),
  })
  .strict();

const consentSchema = z
  .object({
    analyticsConsent: z.boolean(),
  })
  .strict();

const changePasswordSchema = z
  .object({
    currentPassword: z.string().min(1).max(128),
    newPassword: z.string().min(1).max(128),
  })
  .strict();

const mfaConfirmSchema = z
  .object({
    code: z.string().trim().regex(/^\d{6}$/, 'Enter a 6-digit authenticator code.'),
  })
  .strict();

const mfaDisableSchema = z
  .object({
    currentPassword: z.string().min(1).max(128),
    code: z.string().trim().regex(/^\d{6}$/, 'Enter a 6-digit authenticator code.'),
  })
  .strict();

const deleteAccountSchema = z
  .object({
    currentPassword: z.string().min(1).max(128),
    confirmation: z.literal('DELETE MY ACCOUNT'),
  })
  .strict();

export function createAccountRouter({ db, config, sessions, rateLimiter, audit }) {
  const router = express.Router();
  router.use(requireAuth);

  const sensitiveLimiter = rateLimiter.middleware({
    prefix: 'acct_sensitive',
    limit: 10,
    windowMs: 15 * 60_000,
    keyFn: (req) => req.user.id,
  });

  router.patch('/profile', requireCsrf, (req, res) => {
    const parsed = profileSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Invalid profile settings.' });

    const current = db.prepare('SELECT display_name, theme_preference FROM users WHERE id = ?').get(req.user.id);
    const displayName = parsed.data.displayName ?? current.display_name;
    const themePreference = parsed.data.themePreference ?? current.theme_preference;

    db.prepare(`
      UPDATE users SET display_name = ?, theme_preference = ?, updated_at = datetime('now')
      WHERE id = ?
    `).run(displayName, themePreference, req.user.id);

    audit({ actorUserId: req.user.id, eventType: 'account.profile_updated', outcome: 'success', ip: req.ip });
    return res.json({ displayName, themePreference });
  });

  router.patch('/consent', requireCsrf, (req, res) => {
    const parsed = consentSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Invalid consent value.' });

    const now = new Date().toISOString();
    db.prepare(`
      UPDATE users SET analytics_consent = ?, consent_updated_at = ?, updated_at = datetime('now')
      WHERE id = ?
    `).run(parsed.data.analyticsConsent ? 1 : 0, now, req.user.id);

    audit({
      actorUserId: req.user.id,
      eventType: 'privacy.consent_updated',
      outcome: 'success',
      ip: req.ip,
      metadata: { analyticsConsent: parsed.data.analyticsConsent },
    });
    return res.json({ analyticsConsent: parsed.data.analyticsConsent, consentUpdatedAt: now });
  });

  router.post('/password', sensitiveLimiter, requireCsrf, async (req, res) => {
    const parsed = changePasswordSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Provide current and new passwords.' });

    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    const ok = await verifyPassword(user.password_hash, parsed.data.currentPassword);
    if (!ok) {
      audit({ actorUserId: req.user.id, eventType: 'account.password_change.failed', outcome: 'failure', ip: req.ip });
      return res.status(401).json({ error: 'Current password is incorrect.' });
    }

    const policy = validatePasswordPolicy(parsed.data.newPassword, user.email);
    if (!policy.valid) return res.status(400).json({ error: policy.message });

    if (parsed.data.currentPassword === parsed.data.newPassword) {
      return res.status(400).json({ error: 'New password must be different from your current password.' });
    }

    const nextHash = await hashPassword(parsed.data.newPassword);
    db.prepare(`
      UPDATE users SET password_hash = ?, password_changed_at = datetime('now'), updated_at = datetime('now')
      WHERE id = ?
    `).run(nextHash, user.id);

    // Revoke all other sessions and rotate current session
    sessions.destroyAllForUser(user.id);
    const fresh = sessions.createSession({ userId: user.id, mfaVerified: req.session.mfa_verified, req });
    setSessionCookie(res, config, fresh.rawToken);

    audit({ actorUserId: user.id, eventType: 'account.password_changed', outcome: 'success', ip: req.ip });
    return res.json({ message: 'Password updated and other sessions signed out.', csrfToken: fresh.csrfToken });
  });

  // MFA Setup: generates secret encrypted at rest + local SVG QR (never calls third-party QR APIs!)
  router.post('/mfa/setup', sensitiveLimiter, requireCsrf, async (req, res) => {
    const secret = generateTotpSecret(20);
    const encrypted = encryptField(secret, config.encryptionKey);
    db.prepare("UPDATE users SET mfa_pending_secret_enc = ?, updated_at = datetime('now') WHERE id = ?").run(
      encrypted,
      req.user.id
    );

    const uri = buildOtpAuthUri({ secret, email: req.user.email, issuer: 'Daybook' });
    const qrSvg = await QRCode.toString(uri, {
      type: 'svg',
      errorCorrectionLevel: 'M',
      margin: 1,
      width: 180,
      color: { dark: '#1f1b16', light: '#fdfbf7' },
    });

    audit({ actorUserId: req.user.id, eventType: 'account.mfa.setup_started', outcome: 'success', ip: req.ip });
    return res.json({
      manualSecret: secret,
      qrDataUrl: `data:image/svg+xml;base64,${Buffer.from(qrSvg, 'utf8').toString('base64')}`,
    });
  });

  router.post('/mfa/confirm', sensitiveLimiter, requireCsrf, (req, res) => {
    const parsed = mfaConfirmSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Enter a valid 6-digit code.' });

    const user = db.prepare('SELECT mfa_pending_secret_enc FROM users WHERE id = ?').get(req.user.id);
    if (!user?.mfa_pending_secret_enc) {
      return res.status(400).json({ error: 'Start MFA setup before confirming a code.' });
    }

    const secret = decryptField(user.mfa_pending_secret_enc, config.encryptionKey);
    const verified = verifyTotp(secret, parsed.data.code);
    if (!verified.valid) {
      audit({ actorUserId: req.user.id, eventType: 'account.mfa.confirm_failed', outcome: 'failure', ip: req.ip });
      return res.status(400).json({ error: 'Verification code did not match. Check your authenticator clock.' });
    }

    const recoveryCodes = generateRecoveryCodes(8);

    db.exec('BEGIN IMMEDIATE;');
    try {
      db.prepare(`
        UPDATE users
        SET mfa_enabled = 1, mfa_secret_enc = mfa_pending_secret_enc, mfa_pending_secret_enc = NULL,
            mfa_last_step = ?, updated_at = datetime('now')
        WHERE id = ?
      `).run(verified.step, req.user.id);

      db.prepare('DELETE FROM mfa_recovery_codes WHERE user_id = ?').run(req.user.id);
      const insertCode = db.prepare(
        'INSERT INTO mfa_recovery_codes (id, user_id, code_hash) VALUES (?, ?, ?)'
      );
      for (const code of recoveryCodes) {
        insertCode.run(crypto.randomUUID(), req.user.id, hashRecoveryCode(code, config.pepperKey));
      }
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }

    // Rotate session so mfa_verified = true
    sessions.destroySession(req.session.id);
    const fresh = sessions.createSession({ userId: req.user.id, mfaVerified: true, req });
    setSessionCookie(res, config, fresh.rawToken);

    audit({ actorUserId: req.user.id, eventType: 'account.mfa.enabled', outcome: 'success', ip: req.ip });
    return res.json({
      enabled: true,
      recoveryCodes,
      csrfToken: fresh.csrfToken,
    });
  });

  router.post('/mfa/disable', sensitiveLimiter, requireCsrf, async (req, res) => {
    const parsed = mfaDisableSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Enter your password and current 6-digit code.' });

    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    if (user.role === 'admin') {
      return res.status(400).json({ error: 'Administrators cannot disable multi-factor authentication.' });
    }
    const ok = await verifyPassword(user.password_hash, parsed.data.currentPassword);
    if (!ok) {
      return res.status(401).json({ error: 'Current password is incorrect.' });
    }
    if (!user.mfa_enabled || !user.mfa_secret_enc) {
      return res.status(400).json({ error: 'MFA is not enabled.' });
    }

    const secret = decryptField(user.mfa_secret_enc, config.encryptionKey);
    const verified = verifyTotp(secret, parsed.data.code, user.mfa_last_step);
    if (!verified.valid) {
      return res.status(401).json({ error: 'Invalid authenticator code.' });
    }

    db.exec('BEGIN IMMEDIATE;');
    try {
      db.prepare(`
        UPDATE users
        SET mfa_enabled = 0, mfa_secret_enc = NULL, mfa_pending_secret_enc = NULL,
            mfa_last_step = NULL, updated_at = datetime('now')
        WHERE id = ?
      `).run(req.user.id);
      db.prepare('DELETE FROM mfa_recovery_codes WHERE user_id = ?').run(req.user.id);
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }

    audit({ actorUserId: req.user.id, eventType: 'account.mfa.disabled', outcome: 'success', ip: req.ip });
    return res.json({ enabled: false });
  });

  // Active sessions list
  router.get('/sessions', (req, res) => {
    const rows = db
      .prepare(`
        SELECT id, user_agent, mfa_verified, created_at, last_seen_at, expires_at
        FROM sessions
        WHERE user_id = ?
        ORDER BY last_seen_at DESC
      `)
      .all(req.user.id);

    return res.json({
      sessions: rows.map((r) => ({
        id: r.id,
        userAgent: r.user_agent,
        mfaVerified: r.mfa_verified === 1,
        createdAt: r.created_at,
        lastSeenAt: r.last_seen_at,
        expiresAt: r.expires_at,
        isCurrent: r.id === req.session.id,
      })),
    });
  });

  router.delete('/sessions/:id', requireCsrf, (req, res) => {
    const idCheck = z.string().uuid().safeParse(req.params.id);
    if (!idCheck.success) return res.status(400).json({ error: 'Invalid session identifier.' });

    const info = db
      .prepare('DELETE FROM sessions WHERE id = ? AND user_id = ?')
      .run(idCheck.data, req.user.id);
    if (info.changes === 0) return res.status(404).json({ error: 'Session not found.' });

    if (idCheck.data === req.session.id) {
      clearSessionCookie(res, config);
    }
    audit({ actorUserId: req.user.id, eventType: 'account.session_revoked', outcome: 'success', ip: req.ip });
    return res.json({ revoked: true, signedOutCurrent: idCheck.data === req.session.id });
  });

  router.post('/sessions/revoke-others', requireCsrf, (req, res) => {
    sessions.destroyOthersForUser(req.user.id, req.session.id);
    audit({ actorUserId: req.user.id, eventType: 'account.other_sessions_revoked', outcome: 'success', ip: req.ip });
    return res.json({ revoked: true });
  });

  // Privacy right of access: export all user data as JSON (excluding secrets/hashes)
  router.get('/export', sensitiveLimiter, (req, res) => {
    const userRow = db
      .prepare(`
        SELECT id, email, display_name, role, email_verified_at, mfa_enabled,
               theme_preference, analytics_consent, consent_updated_at, created_at, updated_at
        FROM users WHERE id = ?
      `)
      .get(req.user.id);

    const projects = db
      .prepare('SELECT id, name, color_key, created_at FROM projects WHERE user_id = ?')
      .all(req.user.id);

    const tasksRaw = db
      .prepare('SELECT * FROM tasks WHERE user_id = ? ORDER BY code_num ASC')
      .all(req.user.id);

    const tasks = tasksRaw.map((t) => ({
      id: t.id,
      code: `DB-${String(t.code_num).padStart(3, '0')}`,
      title: t.title,
      notes: t.notes_enc ? decryptField(t.notes_enc, config.encryptionKey) : '',
      referenceUrl: t.reference_url,
      projectId: t.project_id,
      priority: t.priority,
      status: t.status,
      dueDate: t.due_date,
      completedAt: t.completed_at,
      createdAt: t.created_at,
    }));

    const attachments = db
      .prepare('SELECT id, task_id, original_name, mime_type, size_bytes, created_at FROM attachments WHERE user_id = ?')
      .all(req.user.id);

    audit({ actorUserId: req.user.id, eventType: 'privacy.data_exported', outcome: 'success', ip: req.ip });
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="daybook-account-export.json"');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    return res.send(JSON.stringify({ exportedAt: new Date().toISOString(), account: userRow, projects, tasks, attachments }, null, 2));
  });

  // Privacy right to erasure: permanently delete account, encrypted tasks, and stored files
  router.post('/delete', sensitiveLimiter, requireCsrf, async (req, res) => {
    const parsed = deleteAccountSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Enter your password and type DELETE MY ACCOUNT to confirm.' });
    }

    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    const ok = await verifyPassword(user.password_hash, parsed.data.currentPassword);
    if (!ok) {
      audit({ actorUserId: req.user.id, eventType: 'account.delete.failed', outcome: 'failure', ip: req.ip });
      return res.status(401).json({ error: 'Current password is incorrect.' });
    }

    // Collect attachment filenames before cascading delete
    const files = db.prepare('SELECT storage_name FROM attachments WHERE user_id = ?').all(user.id);

    db.prepare('DELETE FROM users WHERE id = ?').run(user.id);
    for (const file of files) {
      try {
        const p = resolveSafeStoragePath(config.uploadDir, file.storage_name);
        if (fs.existsSync(p)) fs.unlinkSync(p);
      } catch {
        // ignore missing file
      }
    }

    clearSessionCookie(res, config);
    audit({ eventType: 'privacy.account_deleted', outcome: 'success', ip: req.ip });
    return res.json({ deleted: true });
  });

  return router;
}
