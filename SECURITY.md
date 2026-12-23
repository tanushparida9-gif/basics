# Security Architecture & Risk Register

Daybook is engineered against the OWASP Top 10 and OWASP ASVS as practical reference baselines. **Automated tests and checklists do not make any website 100% secure.** Security requires ongoing review, patching, monitoring, and hardened hosting.

## Implemented controls

| Category | Control | Location |
| --- | --- | --- |
| Password hashing | Argon2id (`@node-rs/argon2`, 19 MiB, t=2, p=1) with dummy-verify timing mitigation for unknown accounts | `server/security/password.mjs` |
| Password policy | 12–128 chars, common password blocklist, email-name check, 3/4 character classes or 16+ char passphrase | `server/security/password.mjs` |
| MFA / TOTP | RFC 6238 (SHA-1, 6 digits, 30s, ±1 skew), step replay protection, AES-256-GCM encrypted secret, local SVG QR (`qrcode`), 8 HMAC-hashed single-use recovery codes | `server/security/totp.mjs`, `server/routes/account.mjs` |
| Sessions & cookies | 32-byte CSPRNG tokens stored SHA-256 hashed in SQLite, `HttpOnly`, `SameSite=Lax`, `Secure` (and `__Host-` prefix) in production/HTTPS, 30m idle / 12h absolute expiry, rotation on login/MFA/password change | `server/middleware/auth.mjs` |
| CSRF & CORS | Synchronizer `X-CSRF-Token` verified with `crypto.timingSafeEqual`, `Origin` + `Sec-Fetch-Site` checks, strict trusted-origin CORS allowlist | `server/security/csrf.mjs`, `server/app.mjs` |
| Brute force | SQLite-backed sliding-window rate limiter on global API, auth, MFA, reset, export, and admin writes; 5-strike 15m account lockout | `server/security/rateLimit.mjs`, `server/routes/auth.mjs` |
| SQL Injection | 100% parameterized `node:sqlite` queries and allow-listed `ORDER BY` clauses | `server/routes/*.mjs` |
| XSS & CSP | Zero `innerHTML`/`outerHTML`/`eval`; DOM built with `textContent`; strict CSP (`script-src 'self'`, `style-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`), no inline scripts/styles/event handlers | `server/security/headers.mjs`, `public/js/ui.js` |
| SSRF & Redirects | Zero server-side outbound fetches of user URLs; URL validator blocks private/loopback/link-local IPs and non-http(s) schemes; open-redirect guard permits single-slash relative paths only | `server/security/validators.mjs` |
| Access Control / IDOR | Every task, project, and attachment query filters by `AND user_id = ?`; UUIDv4 IDs; admins cannot inspect private user task contents | `server/routes/tasks.mjs`, `server/routes/projects.mjs`, `server/routes/attachments.mjs` |
| Mass Assignment | Strict Zod `.strict()` schemas picking explicit fields on every write endpoint | `server/routes/*.mjs` |
| File Uploads | 2 MB cap, max 5 files/task, extension allowlist (`.png`, `.jpg`, `.jpeg`, `.webp`, `.pdf`, `.txt`), magic-byte inspection, SVG/HTML blocked, UUID filenames outside `public/`, `Content-Disposition: attachment` + `nosniff` | `server/routes/attachments.mjs`, `server/security/validators.mjs` |
| Field Encryption | AES-256-GCM (`enc:v1:<iv>:<tag>:<ct>`) for TOTP secrets and private task notes | `server/security/crypto.mjs` |
| Admin Security | `role === 'admin'` AND active MFA verification enforced server-side; self-lock blocked; confirmation phrases required for locking accounts and creating backups; redacted audit log | `server/middleware/auth.mjs`, `server/routes/admin.mjs` |
| Security Headers | CSP, HSTS (on HTTPS/production), `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, `CORP`; `X-Powered-By` and deprecated `X-XSS-Protection` omitted | `server/security/headers.mjs` |
| CSV Export | Formula-injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r` prefixed with `'`) | `server/security/validators.mjs` |

## Remaining risks & operational requirements

1. **SMTP delivery not wired to a live provider yet.** `server/services/mailer.mjs` writes verification and password reset emails to `data/outbox/` in local development. Before exposing the site publicly, integrate a TLS SMTP transport (e.g., Nodemailer with SPF/DKIM/DMARC).
2. **TLS termination and reverse proxy.** The Node server binds to HTTP (`127.0.0.1:3000`). Production deployments must terminate HTTPS at a hardened reverse proxy (Nginx, Caddy, or managed edge), enable `TRUST_PROXY=true` only behind that proxy, and set `FORCE_SECURE_COOKIES=true`.
3. **Single-node SQLite scaling & backups.** SQLite works well for single-instance deployments with WAL mode. Multi-instance horizontal scaling requires migrating to PostgreSQL with least-privilege database roles and encrypted offsite backups.
4. **Key management & rotation.** `ENCRYPTION_KEY` and `PEPPER_KEY` are read from environment variables. Store them in a dedicated secrets manager in production and plan a key-versioning rotation process if compromised.
5. **Malware scanning for uploads.** Magic-byte validation blocks spoofed executables and scripts, but does not replace antivirus/CDR scanning (e.g., ClamAV) for high-risk user uploads.
6. **External security testing.** Perform periodic independent penetration testing, DAST scanning (e.g., OWASP ZAP), and dependency monitoring (`npm audit`, Dependabot, CodeRabbit) before and after launch.
