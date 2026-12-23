import crypto from 'node:crypto';
import express from 'express';
import { z } from 'zod';
import { requireAuth } from '../middleware/auth.mjs';
import { requireCsrf } from '../security/csrf.mjs';

const projectSchema = z
  .object({
    name: z.string().trim().min(1).max(40),
    colorKey: z.enum(['moss', 'slate', 'amber', 'rust', 'stone']).optional().default('moss'),
  })
  .strict();

export function createProjectsRouter({ db }) {
  const router = express.Router();
  router.use(requireAuth);

  router.get('/', (req, res) => {
    const rows = db
      .prepare(`
        SELECT p.id, p.name, p.color_key, p.created_at,
               (SELECT COUNT(*) FROM tasks t WHERE t.project_id = p.id AND t.user_id = p.user_id AND t.status = 'open') AS open_count
        FROM projects p
        WHERE p.user_id = ?
        ORDER BY p.created_at ASC
      `)
      .all(req.user.id);

    return res.json({
      projects: rows.map((r) => ({
        id: r.id,
        name: r.name,
        colorKey: r.color_key,
        openCount: Number(r.open_count || 0),
        createdAt: r.created_at,
      })),
    });
  });

  router.post('/', requireCsrf, (req, res) => {
    const parsed = projectSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'Enter a project name (1 to 40 characters).' });

    const countRow = db.prepare('SELECT COUNT(*) AS cnt FROM projects WHERE user_id = ?').get(req.user.id);
    if (Number(countRow.cnt) >= 20) {
      return res.status(400).json({ error: 'Maximum of 20 projects per account reached.' });
    }

    const id = crypto.randomUUID();
    db.prepare('INSERT INTO projects (id, user_id, name, color_key) VALUES (?, ?, ?, ?)').run(
      id,
      req.user.id,
      parsed.data.name,
      parsed.data.colorKey
    );

    return res.status(201).json({
      project: {
        id,
        name: parsed.data.name,
        colorKey: parsed.data.colorKey,
        openCount: 0,
      },
    });
  });

  router.delete('/:id', requireCsrf, (req, res) => {
    const idCheck = z.string().uuid().safeParse(req.params.id);
    if (!idCheck.success) return res.status(400).json({ error: 'Invalid project identifier.' });

    const info = db.prepare('DELETE FROM projects WHERE id = ? AND user_id = ?').run(idCheck.data, req.user.id);
    if (info.changes === 0) return res.status(404).json({ error: 'Project not found.' });
    return res.json({ deleted: true });
  });

  return router;
}
