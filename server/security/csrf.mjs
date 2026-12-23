import { timingSafeEqualStr } from './crypto.mjs';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * Validates Origin and Fetch Metadata on state-changing requests.
 */
export function verifyOrigin(config) {
  const allowedSet = new Set(config.allowedOrigins);
  return (req, res, next) => {
    if (SAFE_METHODS.has(req.method)) return next();

    const secFetchSite = req.get('sec-fetch-site');
    if (secFetchSite && !['same-origin', 'none'].includes(secFetchSite)) {
      return res.status(403).json({ error: 'Cross-site request blocked.' });
    }

    const origin = req.get('origin');
    if (origin) {
      const cleanOrigin = origin.replace(/\/+$/, '');
      if (!allowedSet.has(cleanOrigin)) {
        return res.status(403).json({ error: 'Request origin is not permitted.' });
      }
    } else if (config.isProduction) {
      // In production, require Origin or Referer on browser state-changing requests
      const referer = req.get('referer');
      if (referer) {
        try {
          const refOrigin = new URL(referer).origin;
          if (!allowedSet.has(refOrigin)) {
            return res.status(403).json({ error: 'Request referer is not permitted.' });
          }
        } catch {
          return res.status(403).json({ error: 'Invalid request referer.' });
        }
      }
    }

    return next();
  };
}

/**
 * Synchronizer CSRF check bound to the authenticated session.
 */
export function requireCsrf(req, res, next) {
  if (SAFE_METHODS.has(req.method)) return next();
  if (!req.session) {
    return res.status(401).json({ error: 'Authentication required.' });
  }
  const headerToken = req.get('x-csrf-token');
  if (!headerToken || !timingSafeEqualStr(headerToken, req.session.csrf_token)) {
    return res.status(403).json({ error: 'Invalid or missing CSRF token.' });
  }
  return next();
}
