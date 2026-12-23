# Daybook

A calm, security-hardened to-do task workspace built with Node.js, Express 5, built-in SQLite (`node:sqlite`), Argon2id, RFC 6238 TOTP MFA, AES-256-GCM field-level encryption, strict Content-Security-Policy, and zero third-party frontend scripts.

## Features

- **Workspace:** Views (`Today`, `Upcoming`, `All open`, `Completed`), custom projects, priority tags, due dates, search, sorting, keyboard shortcuts (`N`, `/`, `J`/`K`, `X`, `Esc`), 7-day completion SVG chart, and safe CSV export.
- **Authentication:** Registration with strong password policy (12+ chars), Argon2id hashing, email verification tokens (hashed at rest, single-use), expiring password resets, TOTP MFA with locally generated SVG QR codes and 8 single-use hashed recovery codes, idle and absolute session expiration, brute-force rate limiting and account lockout.
- **Encrypted data and attachments:** Private task notes and MFA secrets encrypted with AES-256-GCM before storage. Verified file uploads (PNG, JPG, WEBP, PDF, TXT up to 2 MB) checked via magic bytes and stored under UUID names outside `public/`.
- **Admin panel:** Strict RBAC plus mandatory MFA verification for administrators, user lock/unlock and session revocation with explicit confirmation dialogs, filterable audit logs with redacted secrets and HMAC-hashed IP addresses, and safe SQLite backup snapshots.
- **Privacy:** Minimal data collection, optional consent controls, full JSON account export, permanent account and file erasure, dark/light themes, and WCAG-oriented keyboard/focus support.

## Quick start

1. Install dependencies (Node.js 22.5+ required; tested on Node.js 26.15.1):

   ```bash
   npm install
   ```

2. Copy `.env.example` to `.env` (optional for local dev; required for production):

   ```bash
   cp .env.example .env
   ```

3. Start the development server:

   ```bash
   npm run dev
   ```

   Open `http://127.0.0.1:3000`. In local development, verification and password reset emails are written to `data/outbox/` rather than sent over SMTP or leaked in API responses.

4. Create an administrator account without hardcoded passwords:

   ```bash
   ADMIN_EMAIL=admin@example.com ADMIN_PASSWORD="YourStrong!Password123" npm run seed:admin
   ```

   Sign in, open **Account and security**, enroll TOTP MFA, and then visit `/admin`.

## Checks and maintenance

```bash
npm test              # Security & integration tests (node:test)
npm run security:scan # Static SAST & secret scan across source files
npm run audit         # Dependency vulnerability check
npm run backup        # Safe SQLite VACUUM INTO snapshot in data/backups/
```

## Documentation

- [SECURITY.md](SECURITY.md) — Implemented controls, OWASP mapping, and remaining security risks.
- [DEPLOYMENT.md](DEPLOYMENT.md) — Production hardening, TLS proxy setup, backups, and operations.

> Note: No web application can be guaranteed 100% secure. Security requires continuous testing, monitoring, dependency updates, and proper deployment configuration.
"# basics" 
