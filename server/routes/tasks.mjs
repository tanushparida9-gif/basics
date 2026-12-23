import crypto from 'node:crypto';
import express from 'express';
import { z } from 'zod';
import { requireAuth } from '../middleware/auth.mjs';
import { decryptField, encryptField } from '../security/crypto.mjs';
import { requireCsrf } from '../security/csrf.mjs';
import {
  isValidDateString,
  sanitizeCsvCell,
  validateSafeExternalUrl,
} from '../security/validators.mjs';

const createTaskSchema = z
  .object({
    title: z.string().trim().min(1).max(160),
    notes: z.string().max(4000).optional().default(''),
    referenceUrl: z.string().max(1000).optional().nullable(),
    projectId: z.string().uuid().optional().nullable(),
    priority: z.enum(['low', 'normal', 'high']).optional().default('normal'),
    dueDate: z.string().optional().nullable(),
  })
  .strict();

const updateTaskSchema = z
  .object({
    title: z.string().trim().min(1).max(160).optional(),
    notes: z.string().max(4000).optional(),
    referenceUrl: z.string().max(1000).optional().nullable(),
    projectId: z.string().uuid().optional().nullable(),
    priority: z.enum(['low', 'normal', 'high']).optional(),
    status: z.enum(['open', 'done']).optional(),
    dueDate: z.string().optional().nullable(),
  })
  .strict();

const SORT_ALLOWLIST = new Map([
  ['due_asc', 'CASE WHEN t.due_date IS NULL THEN 1 ELSE 0 END, t.due_date ASC, t.created_at DESC'],
  ['created_desc', 't.created_at DESC'],
  ['priority_desc', "CASE t.priority WHEN 'high' THEN 0 WHEN 'normal' THEN 1 ELSE 2 END, t.created_at DESC"],
]);

function formatTask(row, encryptionKey) {
  let notes = '';
  if (row.notes_enc) {
    try {
      notes = decryptField(row.notes_enc, encryptionKey);
    } catch {
      notes = '';
    }
  }
  return {
    id: row.id,
    code: `DB-${String(row.code_num).padStart(3, '0')}`,
    codeNum: row.code_num,
    title: row.title,
    notes,
    referenceUrl: row.reference_url || null,
    projectId: row.project_id || null,
    projectName: row.project_name || null,
    projectColor: row.project_color || null,
    priority: row.priority,
    status: row.status,
    dueDate: row.due_date || null,
    completedAt: row.completed_at || null,
    attachmentCount: Number(row.attachment_count || 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function createTasksRouter({ db, config, rateLimiter, audit }) {
  const router = express.Router();
  router.use(requireAuth);

  const exportLimiter = rateLimiter.middleware({
    prefix: 'tasks_export',
    limit: 10,
    windowMs: 60_000,
    keyFn: (req) => req.user.id,
  });

  // List tasks with allow-listed filtering & sorting; strictly scoped by user_id
  router.get('/', (req, res) => {
    const view = String(req.query.view || 'all');
    const q = String(req.query.q || '').trim().slice(0, 100);
    const projectId = req.query.projectId ? String(req.query.projectId) : null;
    const sortKey = SORT_ALLOWLIST.has(String(req.query.sort || '')) ? String(req.query.sort) : 'due_asc';
    const orderBy = SORT_ALLOWLIST.get(sortKey);
    const today = new Date().toISOString().slice(0, 10);

    const conditions = ['t.user_id = ?'];
    const params = [req.user.id];

    if (view === 'today') {
      conditions.push("t.status = 'open' AND (t.due_date IS NULL OR t.due_date <= ?)");
      params.push(today);
    } else if (view === 'upcoming') {
      conditions.push("t.status = 'open' AND t.due_date IS NOT NULL AND t.due_date > ?");
      params.push(today);
    } else if (view === 'open') {
      conditions.push("t.status = 'open'");
    } else if (view === 'done') {
      conditions.push("t.status = 'done'");
    }

    if (projectId && z.string().uuid().safeParse(projectId).success) {
      conditions.push('t.project_id = ?');
      params.push(projectId);
    }

    if (q) {
      conditions.push('t.title LIKE ?');
      params.push(`%${q.replace(/[%_]/g, '')}%`);
    }

    const sql = `
      SELECT t.*, p.name AS project_name, p.color_key AS project_color,
             (SELECT COUNT(*) FROM attachments a WHERE a.task_id = t.id AND a.user_id = t.user_id) AS attachment_count
      FROM tasks t
      LEFT JOIN projects p ON p.id = t.project_id AND p.user_id = t.user_id
      WHERE ${conditions.join(' AND ')}
      ORDER BY ${orderBy}
      LIMIT 200
    `;
    const rows = db.prepare(sql).all(...params);
    return res.json({ tasks: rows.map((row) => formatTask(row, config.encryptionKey)) });
  });

  // Summary stats & 14-day completion trend for the authenticated user
  router.get('/stats', (req, res) => {
    const today = new Date().toISOString().slice(0, 10);
    const counts = db
      .prepare(`
        SELECT
          COUNT(*) AS total,
          SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_count,
          SUM(CASE WHEN status = 'done' THEN 1 ELSE 0 END) AS done_count,
          SUM(CASE WHEN status = 'open' AND due_date = ? THEN 1 ELSE 0 END) AS due_today,
          SUM(CASE WHEN status = 'open' AND due_date IS NOT NULL AND due_date < ? THEN 1 ELSE 0 END) AS overdue,
          SUM(CASE WHEN status = 'open' AND priority = 'high' THEN 1 ELSE 0 END) AS high_open,
          SUM(CASE WHEN status = 'open' AND priority = 'normal' THEN 1 ELSE 0 END) AS normal_open,
          SUM(CASE WHEN status = 'open' AND priority = 'low' THEN 1 ELSE 0 END) AS low_open
        FROM tasks
        WHERE user_id = ?
      `)
      .get(today, today, req.user.id);

    // Last 7 days completed counts
    const days = [];
    const now = new Date();
    for (let i = 6; i >= 0; i -= 1) {
      const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - i));
      const iso = d.toISOString().slice(0, 10);
      const label = d.toLocaleDateString('en-US', { weekday: 'short', timeZone: 'UTC' });
      days.push({ date: iso, label, count: 0 });
    }
    const startDate = days[0].date;
    const trendRows = db
      .prepare(`
        SELECT substr(completed_at, 1, 10) AS day, COUNT(*) AS cnt
        FROM tasks
        WHERE user_id = ? AND status = 'done' AND completed_at IS NOT NULL AND substr(completed_at, 1, 10) >= ?
        GROUP BY substr(completed_at, 1, 10)
      `)
      .all(req.user.id, startDate);

    const trendMap = new Map(trendRows.map((r) => [r.day, Number(r.cnt)]));
    for (const day of days) {
      day.count = trendMap.get(day.date) || 0;
    }

    const doneThisWeek = days.reduce((sum, d) => sum + d.count, 0);

    return res.json({
      total: Number(counts.total || 0),
      open: Number(counts.open_count || 0),
      done: Number(counts.done_count || 0),
      dueToday: Number(counts.due_today || 0),
      overdue: Number(counts.overdue || 0),
      doneThisWeek,
      priorities: {
        high: Number(counts.high_open || 0),
        normal: Number(counts.normal_open || 0),
        low: Number(counts.low_open || 0),
      },
      weekly: days,
    });
  });

  // Safe CSV export with formula injection neutralization
  router.get('/export.csv', exportLimiter, (req, res) => {
    const rows = db
      .prepare(`
        SELECT t.*, p.name AS project_name
        FROM tasks t
        LEFT JOIN projects p ON p.id = t.project_id AND p.user_id = t.user_id
        WHERE t.user_id = ?
        ORDER BY t.code_num ASC
      `)
      .all(req.user.id);

    const header = ['Code', 'Title', 'Project', 'Priority', 'Status', 'Due date', 'Notes', 'Reference URL', 'Created at'];
    const lines = [header.map(sanitizeCsvCell).join(',')];
    for (const r of rows) {
      let notes = '';
      if (r.notes_enc) {
        try {
          notes = decryptField(r.notes_enc, config.encryptionKey);
        } catch {
          notes = '';
        }
      }
      lines.push(
        [
          `DB-${String(r.code_num).padStart(3, '0')}`,
          r.title,
          r.project_name || '',
          r.priority,
          r.status,
          r.due_date || '',
          notes,
          r.reference_url || '',
          r.created_at,
        ]
          .map(sanitizeCsvCell)
          .join(',')
      );
    }

    audit({ actorUserId: req.user.id, eventType: 'tasks.export_csv', outcome: 'success', ip: req.ip });
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="daybook-tasks.csv"');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    return res.send(lines.join('\r\n'));
  });

  router.get('/:id', (req, res) => {
    const idCheck = z.string().uuid().safeParse(req.params.id);
    if (!idCheck.success) return res.status(400).json({ error: 'Invalid task identifier.' });

    const row = db
      .prepare(`
        SELECT t.*, p.name AS project_name, p.color_key AS project_color,
               (SELECT COUNT(*) FROM attachments a WHERE a.task_id = t.id AND a.user_id = t.user_id) AS attachment_count
        FROM tasks t
        LEFT JOIN projects p ON p.id = t.project_id AND p.user_id = t.user_id
        WHERE t.id = ? AND t.user_id = ?
      `)
      .get(idCheck.data, req.user.id);

    if (!row) return res.status(404).json({ error: 'Task not found.' });
    const attachments = db
      .prepare('SELECT id, original_name, mime_type, size_bytes, created_at FROM attachments WHERE task_id = ? AND user_id = ? ORDER BY created_at DESC')
      .all(row.id, req.user.id);

    return res.json({ task: formatTask(row, config.encryptionKey), attachments });
  });

  router.post('/', requireCsrf, (req, res) => {
    const parsed = createTaskSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Please check the task fields.' });
    }

    if (parsed.data.dueDate && !isValidDateString(parsed.data.dueDate)) {
      return res.status(400).json({ error: 'Due date must be a valid YYYY-MM-DD date.' });
    }

    let referenceUrl = null;
    if (parsed.data.referenceUrl) {
      const checked = validateSafeExternalUrl(parsed.data.referenceUrl);
      if (checked?.error) return res.status(400).json({ error: checked.error });
      referenceUrl = checked?.url || null;
    }

    if (parsed.data.projectId) {
      const owned = db
        .prepare('SELECT id FROM projects WHERE id = ? AND user_id = ?')
        .get(parsed.data.projectId, req.user.id);
      if (!owned) return res.status(404).json({ error: 'Project not found.' });
    }

    const nextNumRow = db.prepare('SELECT COALESCE(MAX(code_num), 0) + 1 AS next_num FROM tasks WHERE user_id = ?').get(req.user.id);
    const id = crypto.randomUUID();
    const notesEnc = encryptField(parsed.data.notes, config.encryptionKey);

    db.prepare(`
      INSERT INTO tasks (id, user_id, project_id, code_num, title, notes_enc, reference_url, priority, due_date)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      req.user.id,
      parsed.data.projectId || null,
      Number(nextNumRow.next_num),
      parsed.data.title,
      notesEnc,
      referenceUrl,
      parsed.data.priority,
      parsed.data.dueDate || null
    );

    const row = db
      .prepare(`
        SELECT t.*, p.name AS project_name, p.color_key AS project_color, 0 AS attachment_count
        FROM tasks t
        LEFT JOIN projects p ON p.id = t.project_id AND p.user_id = t.user_id
        WHERE t.id = ? AND t.user_id = ?
      `)
      .get(id, req.user.id);

    return res.status(201).json({ task: formatTask(row, config.encryptionKey) });
  });

  router.patch('/:id', requireCsrf, (req, res) => {
    const idCheck = z.string().uuid().safeParse(req.params.id);
    if (!idCheck.success) return res.status(400).json({ error: 'Invalid task identifier.' });

    const parsed = updateTaskSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid task update fields.' });
    }

    const existing = db.prepare('SELECT * FROM tasks WHERE id = ? AND user_id = ?').get(idCheck.data, req.user.id);
    if (!existing) return res.status(404).json({ error: 'Task not found.' });

    if (parsed.data.dueDate !== undefined && parsed.data.dueDate !== null && parsed.data.dueDate !== '' && !isValidDateString(parsed.data.dueDate)) {
      return res.status(400).json({ error: 'Due date must be a valid YYYY-MM-DD date.' });
    }

    let nextRefUrl = existing.reference_url;
    if (parsed.data.referenceUrl !== undefined) {
      if (!parsed.data.referenceUrl) {
        nextRefUrl = null;
      } else {
        const checked = validateSafeExternalUrl(parsed.data.referenceUrl);
        if (checked?.error) return res.status(400).json({ error: checked.error });
        nextRefUrl = checked?.url || null;
      }
    }

    let nextProjectId = existing.project_id;
    if (parsed.data.projectId !== undefined) {
      if (parsed.data.projectId === null) {
        nextProjectId = null;
      } else {
        const owned = db
          .prepare('SELECT id FROM projects WHERE id = ? AND user_id = ?')
          .get(parsed.data.projectId, req.user.id);
        if (!owned) return res.status(404).json({ error: 'Project not found.' });
        nextProjectId = parsed.data.projectId;
      }
    }

    const nextTitle = parsed.data.title !== undefined ? parsed.data.title : existing.title;
    const nextNotesEnc = parsed.data.notes !== undefined ? encryptField(parsed.data.notes, config.encryptionKey) : existing.notes_enc;
    const nextPriority = parsed.data.priority !== undefined ? parsed.data.priority : existing.priority;
    const nextDue = parsed.data.dueDate !== undefined ? (parsed.data.dueDate || null) : existing.due_date;
    const nextStatus = parsed.data.status !== undefined ? parsed.data.status : existing.status;
    const nextCompletedAt =
      nextStatus === 'done'
        ? existing.status === 'done'
          ? existing.completed_at
          : new Date().toISOString()
        : null;

    db.prepare(`
      UPDATE tasks
      SET title = ?, notes_enc = ?, reference_url = ?, project_id = ?, priority = ?, due_date = ?, status = ?, completed_at = ?, updated_at = datetime('now')
      WHERE id = ? AND user_id = ?
    `).run(nextTitle, nextNotesEnc, nextRefUrl, nextProjectId, nextPriority, nextDue, nextStatus, nextCompletedAt, existing.id, req.user.id);

    const row = db
      .prepare(`
        SELECT t.*, p.name AS project_name, p.color_key AS project_color,
               (SELECT COUNT(*) FROM attachments a WHERE a.task_id = t.id AND a.user_id = t.user_id) AS attachment_count
        FROM tasks t
        LEFT JOIN projects p ON p.id = t.project_id AND p.user_id = t.user_id
        WHERE t.id = ? AND t.user_id = ?
      `)
      .get(existing.id, req.user.id);

    return res.json({ task: formatTask(row, config.encryptionKey) });
  });

  router.delete('/:id', requireCsrf, (req, res) => {
    const idCheck = z.string().uuid().safeParse(req.params.id);
    if (!idCheck.success) return res.status(400).json({ error: 'Invalid task identifier.' });

    const info = db.prepare('DELETE FROM tasks WHERE id = ? AND user_id = ?').run(idCheck.data, req.user.id);
    if (info.changes === 0) return res.status(404).json({ error: 'Task not found.' });
    return res.json({ deleted: true });
  });

  return router;
}
