import crypto from 'node:crypto';

export function attachRequestId(req, res, next) {
  const id = crypto.randomUUID();
  req.requestId = id;
  res.setHeader('X-Request-Id', id);
  next();
}

export function notFoundHandler(req, res) {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'Resource not found.', requestId: req.requestId });
  }
  return res.status(404).type('text/plain').send('Not found');
}

export function errorHandler(err, req, res, _next) {
  const status = err?.status && Number.isInteger(err.status) && err.status >= 400 && err.status < 600
    ? err.status
    : err?.type === 'entity.parse.failed'
      ? 400
      : err?.type === 'entity.too.large'
        ? 413
        : 500;

  if (status >= 500) {
    // Log only minimal diagnostics without headers, cookies, bodies, or secrets
    console.error(`[error] requestId=${req.requestId || 'n/a'} status=${status} code=${err?.code || 'ERR'}`);
  }

  const publicMessage =
    status === 400
      ? 'Malformed request payload.'
      : status === 413
        ? 'Request payload exceeds the size limit.'
        : status < 500 && err?.expose
          ? String(err.message)
          : 'An unexpected error occurred. Please try again later.';

  return res.status(status).json({
    error: publicMessage,
    requestId: req.requestId,
  });
}
