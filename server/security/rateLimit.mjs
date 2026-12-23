/**
 * Persistent SQLite-backed fixed/sliding window rate limiter.
 * Survives process restarts and avoids unbounded memory growth.
 */
export function createRateLimiter(db) {
  const selectStmt = db.prepare('SELECT count, reset_at FROM rate_limits WHERE key = ?');
  const upsertStmt = db.prepare(`
    INSERT INTO rate_limits (key, count, reset_at) VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET count = excluded.count, reset_at = excluded.reset_at
  `);
  const cleanupStmt = db.prepare('DELETE FROM rate_limits WHERE reset_at < ?');

  let lastCleanup = 0;

  function checkAndIncrement(key, limit, windowMs, nowMs = Date.now()) {
    if (nowMs - lastCleanup > 60_000) {
      cleanupStmt.run(nowMs);
      lastCleanup = nowMs;
    }
    const existing = selectStmt.get(key);
    if (!existing || existing.reset_at <= nowMs) {
      const resetAt = nowMs + windowMs;
      upsertStmt.run(key, 1, resetAt);
      return { allowed: true, remaining: limit - 1, resetAt };
    }
    if (existing.count >= limit) {
      return {
        allowed: false,
        remaining: 0,
        resetAt: existing.reset_at,
        retryAfterSec: Math.max(1, Math.ceil((existing.reset_at - nowMs) / 1000)),
      };
    }
    const nextCount = existing.count + 1;
    upsertStmt.run(key, nextCount, existing.reset_at);
    return { allowed: true, remaining: Math.max(0, limit - nextCount), resetAt: existing.reset_at };
  }

  function reset(key) {
    db.prepare('DELETE FROM rate_limits WHERE key = ?').run(key);
  }

  function middleware({ prefix, limit, windowMs, keyFn }) {
    return (req, res, next) => {
      const suffix = keyFn ? keyFn(req) : req.ip || 'unknown';
      const result = checkAndIncrement(`${prefix}:${suffix}`, limit, windowMs);
      res.setHeader('RateLimit-Limit', String(limit));
      res.setHeader('RateLimit-Remaining', String(result.remaining));
      if (!result.allowed) {
        res.setHeader('Retry-After', String(result.retryAfterSec));
        return res.status(429).json({
          error: 'Too many requests. Please wait before trying again.',
          retryAfterSeconds: result.retryAfterSec,
        });
      }
      return next();
    };
  }

  return { checkAndIncrement, reset, middleware };
}
