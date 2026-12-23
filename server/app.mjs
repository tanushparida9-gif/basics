import path from 'node:path';
import express from 'express';
import { openDatabase } from './db/index.mjs';
import { createSessionService } from './middleware/auth.mjs';
import { attachRequestId, errorHandler, notFoundHandler } from './middleware/errors.mjs';
import { createAccountRouter } from './routes/account.mjs';
import { createAdminRouter } from './routes/admin.mjs';
import { createAttachmentsRouter } from './routes/attachments.mjs';
import { createAuthRouter } from './routes/auth.mjs';
import { createProjectsRouter } from './routes/projects.mjs';
import { createTasksRouter } from './routes/tasks.mjs';
import { createAuditLogger } from './security/audit.mjs';
import { verifyOrigin } from './security/csrf.mjs';
import { securityHeaders } from './security/headers.mjs';
import { createRateLimiter } from './security/rateLimit.mjs';
import { createMailer } from './services/mailer.mjs';

const PAGE_ROUTES = [
  ['/', 'index.html'],
  ['/login', 'login.html'],
  ['/register', 'register.html'],
  ['/mfa', 'mfa.html'],
  ['/verify-email', 'verify-email.html'],
  ['/forgot-password', 'forgot-password.html'],
  ['/reset-password', 'reset-password.html'],
  ['/app', 'app.html'],
  ['/settings', 'settings.html'],
  ['/admin', 'admin.html'],
  ['/privacy', 'privacy.html'],
];

export function createApp(config) {
  const db = openDatabase(config.databasePath);
  const audit = createAuditLogger(db, config);
  const rateLimiter = createRateLimiter(db);
  const sessions = createSessionService(db, config);
  const mailer = createMailer(config);

  const app = express();
  app.disable('x-powered-by');
  if (config.trustProxy) {
    app.set('trust proxy', 1);
  }

  app.use(attachRequestId);
  app.use(securityHeaders(config));

  // Strict CORS restricted to trusted origins only
  const allowedOrigins = new Set(config.allowedOrigins);
  app.use((req, res, next) => {
    const origin = req.get('origin');
    if (origin && allowedOrigins.has(origin.replace(/\/+$/, ''))) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PATCH,DELETE,OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type,X-CSRF-Token');
      res.setHeader('Vary', 'Origin');
    }
    if (req.method === 'OPTIONS') {
      return res.status(origin && allowedOrigins.has(origin.replace(/\/+$/, '')) ? 204 : 403).end();
    }
    return next();
  });

  app.use(express.json({ limit: '100kb', strict: true }));
  app.use(verifyOrigin(config));
  app.use(sessions.attachSession);

  // Health check (minimal non-sensitive info)
  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok' });
  });

  // Global API rate limit
  app.use(
    '/api',
    rateLimiter.middleware({
      prefix: 'api_global',
      limit: 300,
      windowMs: 60_000,
    })
  );

  app.use('/api/auth', createAuthRouter({ db, config, sessions, rateLimiter, audit, mailer }));
  app.use('/api/tasks', createTasksRouter({ db, config, rateLimiter, audit }));
  app.use('/api/projects', createProjectsRouter({ db }));
  app.use('/api/attachments', createAttachmentsRouter({ db, config, audit }));
  app.use('/api/account', createAccountRouter({ db, config, sessions, rateLimiter, audit }));
  app.use('/api/admin', createAdminRouter({ db, config, sessions, rateLimiter, audit }));

  // Clean HTML routes (dotfiles: 'allow' handles parent dirs containing a dot while keeping explicit file allowlist)
  for (const [routePath, filename] of PAGE_ROUTES) {
    app.get(routePath, (_req, res) => {
      res.sendFile(path.join(config.publicDir, filename), { dotfiles: 'allow' });
    });
  }

  // Static assets (CSS, JS, SVG) served safely from public/
  // Only block dotfiles relative to publicDir (Express checks root-relative path when root is set)
  app.use(
    express.static(config.publicDir, {
      dotfiles: 'deny',
      index: false,
      extensions: [],
      maxAge: config.isProduction ? '1h' : 0,
    })
  );

  app.use(notFoundHandler);
  app.use(errorHandler);

  return { app, db, mailer, config };
}
