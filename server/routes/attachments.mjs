import crypto from 'node:crypto';
import fs from 'node:fs';
import express from 'express';
import multer from 'multer';
import { z } from 'zod';
import { requireAuth } from '../middleware/auth.mjs';
import { requireCsrf } from '../security/csrf.mjs';
import { resolveSafeStoragePath, validateUploadedFile } from '../security/validators.mjs';

export function createAttachmentsRouter({ db, config, audit }) {
  const router = express.Router();
  router.use(requireAuth);

  fs.mkdirSync(config.uploadDir, { recursive: true, mode: 0o700 });

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: config.maxUploadBytes, files: 1, fields: 4 },
  });

  router.post('/tasks/:taskId', requireCsrf, (req, res, next) => {
    upload.single('file')(req, res, (err) => {
      if (err) {
        if (err.code === 'LIMIT_FILE_SIZE') {
          return res.status(413).json({ error: 'File exceeds the 2 MB limit.' });
        }
        return res.status(400).json({ error: 'Invalid file upload request.' });
      }
      return next();
    });
  }, (req, res) => {
    const taskIdCheck = z.string().uuid().safeParse(req.params.taskId);
    if (!taskIdCheck.success) return res.status(400).json({ error: 'Invalid task identifier.' });

    const task = db
      .prepare('SELECT id FROM tasks WHERE id = ? AND user_id = ?')
      .get(taskIdCheck.data, req.user.id);
    if (!task) return res.status(404).json({ error: 'Task not found.' });

    const countRow = db
      .prepare('SELECT COUNT(*) AS cnt FROM attachments WHERE task_id = ? AND user_id = ?')
      .get(task.id, req.user.id);
    if (Number(countRow.cnt) >= config.maxAttachmentsPerTask) {
      return res.status(400).json({ error: `Maximum of ${config.maxAttachmentsPerTask} attachments per task.` });
    }

    if (!req.file) {
      return res.status(400).json({ error: 'Select a file to upload.' });
    }

    const check = validateUploadedFile(req.file.originalname, req.file.buffer);
    if (!check.valid) {
      audit({ actorUserId: req.user.id, eventType: 'attachment.rejected', outcome: 'denied', ip: req.ip });
      return res.status(400).json({ error: check.error });
    }

    const id = crypto.randomUUID();
    const storageName = `${crypto.randomUUID()}${check.ext}`;
    const targetPath = resolveSafeStoragePath(config.uploadDir, storageName);

    fs.writeFileSync(targetPath, req.file.buffer, { mode: 0o600, flag: 'wx' });

    db.prepare(`
      INSERT INTO attachments (id, task_id, user_id, storage_name, original_name, mime_type, size_bytes)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(id, task.id, req.user.id, storageName, check.safeName, check.mime, req.file.buffer.length);

    audit({ actorUserId: req.user.id, eventType: 'attachment.uploaded', outcome: 'success', ip: req.ip });
    return res.status(201).json({
      attachment: {
        id,
        original_name: check.safeName,
        mime_type: check.mime,
        size_bytes: req.file.buffer.length,
      },
    });
  });

  router.get('/:id/download', (req, res) => {
    const idCheck = z.string().uuid().safeParse(req.params.id);
    if (!idCheck.success) return res.status(400).json({ error: 'Invalid attachment identifier.' });

    const row = db
      .prepare('SELECT * FROM attachments WHERE id = ? AND user_id = ?')
      .get(idCheck.data, req.user.id);
    if (!row) return res.status(404).json({ error: 'Attachment not found.' });

    const filePath = resolveSafeStoragePath(config.uploadDir, row.storage_name);
    if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'Attachment file is missing.' });

    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${row.original_name.replace(/"/g, '')}"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    return res.sendFile(filePath);
  });

  router.delete('/:id', requireCsrf, (req, res) => {
    const idCheck = z.string().uuid().safeParse(req.params.id);
    if (!idCheck.success) return res.status(400).json({ error: 'Invalid attachment identifier.' });

    const row = db
      .prepare('SELECT id, storage_name FROM attachments WHERE id = ? AND user_id = ?')
      .get(idCheck.data, req.user.id);
    if (!row) return res.status(404).json({ error: 'Attachment not found.' });

    db.prepare('DELETE FROM attachments WHERE id = ? AND user_id = ?').run(row.id, req.user.id);
    try {
      const filePath = resolveSafeStoragePath(config.uploadDir, row.storage_name);
      if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
    } catch {
      // ignore missing file during cleanup
    }
    return res.json({ deleted: true });
  });

  return router;
}
