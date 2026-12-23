# Deployment Guide

## 1. Prerequisites

- Node.js **22.5+** (LTS 26 recommended) on a patched Linux host or container.
- A reverse proxy terminating TLS 1.2+/1.3 with valid certificates (e.g., Caddy or Nginx).
- Dedicated unprivileged OS user to run the application (never run as `root`).

## 2. Generate production secrets

Generate distinct 32-byte hex keys and store them in your secrets manager or a restricted `.env` file (`chmod 600 .env`):

```bash
node -e "console.log('ENCRYPTION_KEY=' + require('crypto').randomBytes(32).toString('hex'))"
node -e "console.log('PEPPER_KEY=' + require('crypto').randomBytes(32).toString('hex'))"
```

Required production environment variables:

```env
NODE_ENV=production
HOST=127.0.0.1
PORT=3000
APP_ORIGIN=https://tasks.yourdomain.example
ALLOWED_ORIGINS=https://tasks.yourdomain.example
FORCE_SECURE_COOKIES=true
TRUST_PROXY=true
ENCRYPTION_KEY=<64-hex-chars>
PEPPER_KEY=<64-hex-chars>
DATABASE_PATH=/var/lib/daybook/daybook.db
UPLOAD_DIR=/var/lib/daybook/uploads
BACKUP_DIR=/var/backups/daybook
MAIL_OUTBOX_DIR=/var/lib/daybook/outbox
```

Note: The server **refuses to start** in `production` mode if `ENCRYPTION_KEY` or `PEPPER_KEY` is missing or if `APP_ORIGIN` does not use `https://`.

## 3. Install & verify

```bash
npm ci --omit=dev
npm run security:scan
npm run audit
```

(Run `npm test` in CI before building the production artifact.)

## 4. Storage permissions

Keep `DATABASE_PATH`, `UPLOAD_DIR`, and `BACKUP_DIR` outside `public/` and restrict permissions:

```bash
sudo mkdir -p /var/lib/daybook/uploads /var/backups/daybook /var/lib/daybook/outbox
sudo chown -R daybook:daybook /var/lib/daybook /var/backups/daybook
sudo chmod 700 /var/lib/daybook /var/lib/daybook/uploads /var/backups/daybook /var/lib/daybook/outbox
```

## 5. Reverse proxy (Caddy example)

```caddyfile
tasks.yourdomain.example {
  reverse_proxy 127.0.0.1:3000 {
    header_up X-Forwarded-Proto {scheme}
    header_up X-Forwarded-For {remote_host}
  }
}
```

## 6. Bootstrap administrator account

```bash
ADMIN_EMAIL=you@yourdomain.example ADMIN_PASSWORD="UseAPassphrase!123456" npm run seed:admin
```

Immediately sign in, navigate to **Account and security**, enable TOTP MFA, store the 8 recovery codes in a password manager, and confirm `/admin` loads.

## 7. Automated backups

Schedule a daily snapshot via cron or systemd timer and replicate offsite encrypted:

```bash
0 3 * * * cd /srv/daybook && /usr/bin/node scripts/backup.mjs
```

Periodically test restoring a backup file into a staging instance and verifying `PRAGMA integrity_check;`.
