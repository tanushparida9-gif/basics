import express from 'express';
import { z } from 'zod';
import { createDatabaseBackup } from '../db/index.mjs';
import { requireAdmin } from '../middleware/auth.mjs';
import { requireCsrf } from '../security/csrf.mjs';

const lockSchema = z
  .object({
    locked: z.boolean(),
    minutes: z.number().int().min(5).max(10080).optional().default(60),
    confirmation: z.literal('CONFIRM'),
  })
  .strict();

const backupSchema = z
  .object({
    confirmation: z.literal('BACKUP'),
  })
  .strict();

export function createAdminRouter({ db, config, sessions, rateLimiter, audit }) {
  const router = express.Router();
  router.use(requireAdmin);

  const adminWriteLimiter = rateLimiter.middleware({
    prefix: 'admin_write',
    limit: 20,
    windowMs: 60_000,
    keyFn: (req) => req.user.id,
  });

  // Security posture summary (no private task contents — least privilege!)
  router.get('/overview', (req, res) => {
    const usersRow = db
      .prepare(`
        SELECT
          COUNT(*) AS total_users,
          SUM(CASE WHEN role = 'admin' THEN 1 ELSE 0 END) AS admin_count,
          SUM(CASE WHEN mfa_enabled = 1 THEN 1 ELSE 0 END) AS mfa_count,
          SUM(CASE WHEN email_verified_at IS NOT NULL THEN 1 ELSE 0 END) AS verified_count,
          SUM(CASE WHEN locked_until IS NOT NULL AND locked_until > ? THEN 1 ELSE 0 END) AS locked_count
        FROM users
      `)
      .get(new Date().toISOString());

    const activeSessions = db
      .prepare('SELECT COUNT(*) AS cnt FROM sessions WHERE expires_at > ?')
      .get(new Date().toISOString());

    const failed24h = db
      .prepare(`
        SELECT COUNT(*) AS cnt FROM audit_logs
        WHERE outcome IN ('failure', 'denied') AND created_at >= datetime('now', '-24 hours')
      `)
      .get();

    return res.json({
      stats: {
        totalUsers: Number(usersRow.total_users || 0),
        adminUsers: Number(usersRow.admin_count || 0),
        mfaEnabledUsers: Number(usersRow.mfa_count || 0),
        verifiedUsers: Number(usersRow.verified_count || 0),
        lockedUsers: Number(usersRow.locked_count || 0),
        activeSessions: Number(activeSessions.cnt || 0),
        securityAlerts24h: Number(failed24h.cnt || 0),
      },
      controls: {
        passwordHashing: 'Argon2id',
        fieldEncryption: 'AES-256-GCM',
        cspStrict: true,
        csrfSynchronizer: true,
        adminMfaEnforced: true,
        secureCookies: config.forceSecureCookies,
        nodeEnv: config.nodeEnv,
      },
    });
  });

  router.get('/users', (req, res) => {
    const q = String(req.query.q || '').trim().slice(0, 80);
    const params = [];
    let where = '';
    if (q) {
      where = 'WHERE email LIKE ? OR display_name LIKE ?';
      const like = `%${q.replace(/[%_]/g, '')}%`;
      params.push(like, like);
    }

    const rows = db
      .prepare(`
        SELECT id, email, display_name, role, email_verified_at, mfa_enabled,
               locked_until, failed_login_attempts, created_at
        FROM users
        ${where}
        ORDER BY created_at DESC
        LIMIT 100
      `)
      .all(...params);

    const nowMs = Date.now();
    return res.json({
      users: rows.map((u) => ({
        id: u.id,
        email: u.email,
        displayName: u.display_name,
        role: u.role,
        emailVerified: Boolean(u.email_verified_at),
        mfaEnabled: u.mfa_enabled === 1,
        locked: Boolean(u.locked_until && Date.parse(u.locked_until) > nowMs),
        lockedUntil: u.locked_until,
        createdAt: u.created_at,
      })),
    });
  });

  router.patch('/users/:id/lock', adminWriteLimiter, requireCsrf, (req, res) => {
    const idCheck = z.string().uuid().safeParse(req.params.id);
    if (!idCheck.success) return res.status(400).json({ error: 'Invalid user identifier.' });

    const parsed = lockSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Confirmation required for lock status change.' });

    if (idCheck.data === req.user.id) {
      return res.status(400).json({ error: 'You cannot lock your own administrator account.' });
    }

    const target = db.prepare('SELECT id, role FROM users WHERE id = ?').get(idCheck.data);
    if (!target) return res.status(404).json({ error: 'User not found.' });

    const lockedUntil = parsed.data.locked
      ? new Date(Date.now() + parsed.data.minutes * 60_000).toISOString()
      : null;

    db.prepare("UPDATE users SET locked_until = ?, failed_login_attempts = 0, updated_at = datetime('now') WHERE id = ?").run(
      lockedUntil,
      target.id
    );
    if (parsed.data.locked) {
      sessions.destroyAllForUser(target.id);
    }

    audit({
      actorUserId: req.user.id,
      targetUserId: target.id,
      eventType: parsed.data.locked ? 'admin.user_locked' : 'admin.user_unlocked',
      outcome: 'success',
      ip: req.ip,
    });
    return res.json({ userId: target.id, locked: parsed.data.locked, lockedUntil });
  });

  router.post('/users/:id/revoke-sessions', adminWriteLimiter, requireCsrf, (req, res) => {
    const idCheck = z.string().uuid().safeParse(req.params.id);
    if (!idCheck.success) return res.status(400).json({ error: 'Invalid user identifier.' });

    const target = db.prepare('SELECT id FROM users WHERE id = ?').get(idCheck.data);
    if (!target) return res.status(404).json({ error: 'User not found.' });

    sessions.destroyAllForUser(target.id);
    audit({
      actorUserId: req.user.id,
      targetUserId: target.id,
      eventType: 'admin.sessions_revoked',
      outcome: 'success',
      ip: req.ip,
    });
    return res.json({ revoked: true });
  });

  router.get('/audit-logs', (req, res) => {
    const outcome = String(req.query.outcome || '');
    const eventFilter = String(req.query.event || '').trim().slice(0, 60);
    const conditions = [];
    const params = [];

    if (['success', 'failure', 'denied'].includes(outcome)) {
      conditions.push('a.outcome = ?');
      params.push(outcome);
    }
    if (eventFilter) {
      conditions.push('a.event_type LIKE ?');
      params.push(`%${eventFilter.replace(/[%_]/g, '')}%`);
    }

    const where = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const rows = db
      .prepare(`
        SELECT a.id, a.event_type, a.outcome, a.ip_hash, a.metadata_json, a.created_at,
               u.email AS actor_email
        FROM audit_logs a
        LEFT JOIN users u ON u.id = a.actor_user_id
        ${where}
        ORDER BY a.created_at DESC
        LIMIT 100
      `)
      .all(...params);

    return res.json({
      logs: rows.map((r) => ({
        id: r.id,
        eventType: r.event_type,
        outcome: r.outcome,
        actorEmail: r.actor_email || 'anonymous',
        ipHash: r.ip_hash,
        metadata: r.metadata_json,
        createdAt: r.created_at,
      })),
    });
  });

  router.post('/backup', adminWriteLimiter, requireCsrf, (req, res) => {
    const parsed = backupSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Explicit backup confirmation required.' });

    const result = createDatabaseBackup(db, config.backupDir);
    audit({
      actorUserId: req.user.id,
      eventType: 'admin.backup_created',
      outcome: 'success',
      ip: req.ip,
      metadata: { filename: result.filename },
    });
    return res.status(201).json({ filename: result.filename, createdAt: result.createdAt });
  });

  return router;
}
