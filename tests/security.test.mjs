import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { createApp } from '../server/app.mjs';
import { createConfig } from '../server/config.mjs';
import { createDatabaseBackup } from '../server/db/index.mjs';
import { hashPassword } from '../server/security/password.mjs';
import { computeTotpAtStep } from '../server/security/totp.mjs';
import {
  resolveSafeStoragePath,
  safeRedirectPath,
  sanitizeCsvCell,
  validateSafeExternalUrl,
} from '../server/security/validators.mjs';

let server;
let baseUrl;
let appCtx;
let tempDir;

function parseSetCookie(res) {
  const raw = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
  if (raw.length === 0) {
    const single = res.headers.get('set-cookie');
    if (single) raw.push(single);
  }
  return raw[0] || '';
}

function cookiePair(setCookieStr) {
  return setCookieStr.split(';')[0];
}

async function req(urlPath, { method = 'GET', body, cookie, csrf, headers = {} } = {}) {
  const h = { ...headers };
  if (cookie) h.Cookie = cookie;
  if (csrf) h['X-CSRF-Token'] = csrf;
  const isForm = body instanceof FormData;
  if (body !== undefined && !isForm && !h['Content-Type']) {
    h['Content-Type'] = 'application/json';
  }
  return fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: h,
    body: isForm ? body : body !== undefined ? JSON.stringify(body) : undefined,
  });
}

before(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'daybook-test-'));
  const config = createConfig({
    NODE_ENV: 'test',
    DATABASE_PATH: path.join(tempDir, 'test.db'),
    UPLOAD_DIR: path.join(tempDir, 'uploads'),
    BACKUP_DIR: path.join(tempDir, 'backups'),
    MAIL_OUTBOX_DIR: path.join(tempDir, 'outbox'),
    APP_ORIGIN: 'http://127.0.0.1:0',
    ALLOWED_ORIGINS: 'http://127.0.0.1:0,http://localhost:3000',
    LOCKOUT_MAX_ATTEMPTS: '5',
    LOCKOUT_DURATION_MINUTES: '15',
  });
  appCtx = createApp(config);
  await new Promise((resolve) => {
    server = appCtx.app.listen(0, '127.0.0.1', resolve);
  });
  const addr = server.address();
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

after(async () => {
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  try {
    appCtx.db.close();
  } catch {
    // ignore
  }
  fs.rmSync(tempDir, { recursive: true, force: true });
});

test('security headers are strict and avoid deprecated headers', async () => {
  const res = await req('/');
  assert.equal(res.status, 200);
  const csp = res.headers.get('content-security-policy');
  assert.ok(csp, 'CSP header must be present');
  assert.ok(!csp.includes('unsafe-inline'), 'CSP must not permit unsafe-inline');
  assert.ok(!csp.includes('unsafe-eval'), 'CSP must not permit unsafe-eval');
  assert.ok(csp.includes("frame-ancestors 'none'"), 'CSP must prevent clickjacking');
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.equal(res.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
  assert.ok(res.headers.get('permissions-policy'));
  assert.equal(res.headers.get('cross-origin-opener-policy'), 'same-origin');
  assert.equal(res.headers.get('x-xss-protection'), null, 'Deprecated X-XSS-Protection must be omitted');
  assert.equal(res.headers.get('x-powered-by'), null, 'X-Powered-By must be stripped');

  // Static CSS and JS assets serve properly (even when project lives inside a dot-prefixed parent dir)
  const cssRes = await req('/css/tokens.css');
  assert.equal(cssRes.status, 200);
  const jsRes = await req('/js/app.js');
  assert.equal(jsRes.status, 200);
});

test('validator guards prevent open redirects, SSRF URLs, path traversal, and CSV injection', () => {
  // Open redirect
  assert.equal(safeRedirectPath('/app'), '/app');
  assert.equal(safeRedirectPath('/settings?tab=mfa'), '/settings?tab=mfa');
  assert.equal(safeRedirectPath('//evil.com'), '/app');
  assert.equal(safeRedirectPath('https://evil.com/phish'), '/app');
  assert.equal(safeRedirectPath('/\\evil.com'), '/app');

  // SSRF URL validation
  assert.ok(validateSafeExternalUrl('http://127.0.0.1:8080/admin').error);
  assert.ok(validateSafeExternalUrl('http://169.254.169.254/latest/meta-data/').error);
  assert.ok(validateSafeExternalUrl('http://10.0.0.1/internal').error);
  assert.ok(validateSafeExternalUrl('http://192.168.1.1/').error);
  assert.ok(validateSafeExternalUrl('javascript:alert(1)').error);
  assert.ok(validateSafeExternalUrl('https://user:pass@example.com').error);
  assert.equal(validateSafeExternalUrl('https://example.com/docs').url, 'https://example.com/docs');

  // Path traversal
  assert.throws(() => resolveSafeStoragePath(path.join(tempDir, 'uploads'), '../../etc/passwd'));
  assert.throws(() => resolveSafeStoragePath(path.join(tempDir, 'uploads'), 'shell.svg'));

  // CSV formula injection
  assert.equal(sanitizeCsvCell('=CMD|"/C calc"!A0'), '"\'=CMD|""/C calc""!A0"');
  assert.equal(sanitizeCsvCell('+1+2'), '"\'+1+2"');
  assert.equal(sanitizeCsvCell('normal task'), '"normal task"');
});

test('registration enforces password policy, blocks mass assignment, and verifies email token', async () => {
  // Weak password rejected
  const weak = await req('/api/auth/register', {
    method: 'POST',
    body: { email: 'alice@example.com', displayName: 'Alice', password: 'short' },
  });
  assert.equal(weak.status, 400);

  // Mass assignment (role injection) rejected
  const mass = await req('/api/auth/register', {
    method: 'POST',
    body: { email: 'alice@example.com', displayName: 'Alice', password: 'Strong!Password99', role: 'admin' },
  });
  assert.equal(mass.status, 400);

  // Valid registration
  const ok = await req('/api/auth/register', {
    method: 'POST',
    body: { email: 'alice@example.com', displayName: 'Alice', password: 'Strong!Password99', analyticsConsent: false },
  });
  assert.equal(ok.status, 201);

  // Duplicate email returns uniform response (no enumeration)
  const dup = await req('/api/auth/register', {
    method: 'POST',
    body: { email: 'alice@example.com', displayName: 'Alice', password: 'Strong!Password99' },
  });
  assert.equal(dup.status, 201);

  // Email verification token from test outbox
  const outbox = appCtx.mailer.getTestOutbox();
  const msg = outbox.find((m) => m.to === 'alice@example.com' && m.subject.includes('Verify'));
  assert.ok(msg, 'Verification email should be queued');
  const token = new URL(msg.link).searchParams.get('token');
  assert.ok(token);

  const verifyOk = await req('/api/auth/verify-email', { method: 'POST', body: { token } });
  assert.equal(verifyOk.status, 200);

  // Replay of single-use verification token fails
  const verifyReplay = await req('/api/auth/verify-email', { method: 'POST', body: { token } });
  assert.equal(verifyReplay.status, 400);
});

test('auth cookies, CSRF enforcement, encrypted notes, IDOR isolation, SQLi, and upload validation', async () => {
  // Register Bob
  await req('/api/auth/register', {
    method: 'POST',
    body: { email: 'bob@example.com', displayName: 'Bob', password: 'Bobs!StrongPassword42' },
  });

  // Login Alice
  const loginA = await req('/api/auth/login', {
    method: 'POST',
    body: { email: 'alice@example.com', password: 'Strong!Password99' },
  });
  assert.equal(loginA.status, 200);
  const setCookie = parseSetCookie(loginA);
  assert.ok(setCookie.includes('HttpOnly'), 'Session cookie must be HttpOnly');
  assert.ok(setCookie.includes('SameSite=Lax'), 'Session cookie must set SameSite');
  const cookieA = cookiePair(setCookie);
  const { csrfToken: csrfA } = await loginA.json();
  assert.ok(csrfA);

  // CSRF missing -> 403
  const noCsrf = await req('/api/tasks', {
    method: 'POST',
    cookie: cookieA,
    body: { title: 'Blocked task' },
  });
  assert.equal(noCsrf.status, 403);

  // Cross-site Sec-Fetch-Site -> 403
  const crossSite = await req('/api/tasks', {
    method: 'POST',
    cookie: cookieA,
    csrf: csrfA,
    headers: { 'Sec-Fetch-Site': 'cross-site' },
    body: { title: 'Blocked cross site' },
  });
  assert.equal(crossSite.status, 403);

  // Create task with XSS-like title and confidential note
  const createRes = await req('/api/tasks', {
    method: 'POST',
    cookie: cookieA,
    csrf: csrfA,
    body: {
      title: "<script>alert('xss')</script> Review keys",
      notes: 'TOP_SECRET_NOTE_TEXT',
      priority: 'high',
      referenceUrl: 'https://example.com/checklist',
    },
  });
  assert.equal(createRes.status, 201);
  const { task } = await createRes.json();

  // Verify note is encrypted at rest in SQLite
  const rawRow = appCtx.db.prepare('SELECT notes_enc FROM tasks WHERE id = ?').get(task.id);
  assert.ok(rawRow.notes_enc.startsWith('enc:v1:'));
  assert.ok(!rawRow.notes_enc.includes('TOP_SECRET_NOTE_TEXT'));

  // SQL injection string in search query returns safely (no crash, no leak)
  const sqli = await req("/api/tasks?q=' OR 1=1 --", { cookie: cookieA });
  assert.equal(sqli.status, 200);
  const sqliJson = await sqli.json();
  assert.equal(sqliJson.tasks.length, 0);

  // Upload invalid SVG -> rejected
  const svgForm = new FormData();
  svgForm.append('file', new Blob(['<svg onload=alert(1)></svg>'], { type: 'image/svg+xml' }), 'evil.svg');
  const svgRes = await req(`/api/attachments/tasks/${task.id}`, {
    method: 'POST',
    cookie: cookieA,
    csrf: csrfA,
    body: svgForm,
  });
  assert.equal(svgRes.status, 400);

  // Upload spoofed PNG (wrong magic bytes) -> rejected
  const fakePng = new FormData();
  fakePng.append('file', new Blob(['not actually a png'], { type: 'image/png' }), 'fake.png');
  const fakePngRes = await req(`/api/attachments/tasks/${task.id}`, {
    method: 'POST',
    cookie: cookieA,
    csrf: csrfA,
    body: fakePng,
  });
  assert.equal(fakePngRes.status, 400);

  // Upload valid PNG magic bytes -> accepted
  const realPngBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);
  const goodPng = new FormData();
  goodPng.append('file', new Blob([realPngBytes], { type: 'image/png' }), '../diagram.png');
  const goodPngRes = await req(`/api/attachments/tasks/${task.id}`, {
    method: 'POST',
    cookie: cookieA,
    csrf: csrfA,
    body: goodPng,
  });
  assert.equal(goodPngRes.status, 201);
  const { attachment } = await goodPngRes.json();
  assert.equal(attachment.original_name, 'diagram.png');

  // Login Bob and attempt IDOR against Alice's task and attachment
  const loginB = await req('/api/auth/login', {
    method: 'POST',
    body: { email: 'bob@example.com', password: 'Bobs!StrongPassword42' },
  });
  const cookieB = cookiePair(parseSetCookie(loginB));
  const { csrfToken: csrfB } = await loginB.json();

  assert.equal((await req(`/api/tasks/${task.id}`, { cookie: cookieB })).status, 404);
  assert.equal((await req(`/api/tasks/${task.id}`, { method: 'PATCH', cookie: cookieB, csrf: csrfB, body: { title: 'Hacked' } })).status, 404);
  assert.equal((await req(`/api/tasks/${task.id}`, { method: 'DELETE', cookie: cookieB, csrf: csrfB })).status, 404);
  assert.equal((await req(`/api/attachments/${attachment.id}/download`, { cookie: cookieB })).status, 404);

  // Regular user denied on admin routes
  assert.equal((await req('/api/admin/overview', { cookie: cookieA })).status, 403);

  // CSV export escapes formulas and sets attachment header
  await req('/api/tasks', {
    method: 'POST',
    cookie: cookieA,
    csrf: csrfA,
    body: { title: '=SUM(1+1)' },
  });
  const csvRes = await req('/api/tasks/export.csv', { cookie: cookieA });
  assert.equal(csvRes.status, 200);
  assert.equal(csvRes.headers.get('x-content-type-options'), 'nosniff');
  assert.ok((await csvRes.text()).includes('"\'=SUM(1+1)"'));

  // Account export omits password_hash and mfa_secret_enc
  const exportRes = await req('/api/account/export', { cookie: cookieA });
  assert.equal(exportRes.status, 200);
  const exportText = await exportRes.text();
  assert.ok(!exportText.includes('password_hash'));
  assert.ok(!exportText.includes('mfa_secret_enc'));
});

test('admin MFA enforcement, TOTP replay protection, and recovery codes', async () => {
  const adminHash = await hashPassword('Admin!StrongPass2026');
  const adminId = crypto.randomUUID();
  appCtx.db.prepare(`
    INSERT INTO users (id, email, display_name, password_hash, role, email_verified_at)
    VALUES (?, 'admin@example.com', 'Admin', ?, 'admin', datetime('now'))
  `).run(adminId, adminHash);

  const loginRes = await req('/api/auth/login', {
    method: 'POST',
    body: { email: 'admin@example.com', password: 'Admin!StrongPass2026' },
  });
  let cookie = cookiePair(parseSetCookie(loginRes));
  let { csrfToken } = await loginRes.json();

  // Admin without MFA is denied on /api/admin/*
  const denied = await req('/api/admin/overview', { cookie });
  assert.equal(denied.status, 403);
  const deniedBody = await denied.json();
  assert.equal(deniedBody.code, 'ADMIN_MFA_REQUIRED');

  // Enroll TOTP MFA
  const setupRes = await req('/api/account/mfa/setup', { method: 'POST', cookie, csrf: csrfToken });
  assert.equal(setupRes.status, 200);
  const { manualSecret, qrDataUrl } = await setupRes.json();
  assert.ok(qrDataUrl.startsWith('data:image/svg+xml;base64,'));

  const stepNow = Math.floor(Date.now() / 1000 / 30);
  const code = computeTotpAtStep(manualSecret, stepNow);
  const confirmRes = await req('/api/account/mfa/confirm', {
    method: 'POST',
    cookie,
    csrf: csrfToken,
    body: { code },
  });
  assert.equal(confirmRes.status, 200);
  cookie = cookiePair(parseSetCookie(confirmRes));
  const confirmBody = await confirmRes.json();
  csrfToken = confirmBody.csrfToken;
  assert.equal(confirmBody.recoveryCodes.length, 8);

  // Admin with verified MFA can access overview
  const overviewRes = await req('/api/admin/overview', { cookie });
  assert.equal(overviewRes.status, 200);

  // Fresh login requires MFA and rejects replayed TOTP code from same step
  const login2 = await req('/api/auth/login', {
    method: 'POST',
    body: { email: 'admin@example.com', password: 'Admin!StrongPass2026' },
  });
  const login2Body = await login2.json();
  assert.equal(login2Body.mfaRequired, true);
  const cookiePending = cookiePair(parseSetCookie(login2));
  const csrfPending = login2Body.csrfToken;

  // Pending session cannot hit protected tasks or admin APIs
  assert.equal((await req('/api/tasks', { cookie: cookiePending })).status, 403);
  assert.equal((await req('/api/admin/overview', { cookie: cookiePending })).status, 403);

  // Replaying same TOTP step must fail
  const replay = await req('/api/auth/mfa/verify', {
    method: 'POST',
    cookie: cookiePending,
    csrf: csrfPending,
    body: { code },
  });
  assert.equal(replay.status, 401);

  // Valid single-use recovery code succeeds and rotates session
  const recCode = confirmBody.recoveryCodes[0];
  const recOk = await req('/api/auth/mfa/verify', {
    method: 'POST',
    cookie: cookiePending,
    csrf: csrfPending,
    body: { code: recCode, useRecoveryCode: true },
  });
  assert.equal(recOk.status, 200);
  const cookieFull = cookiePair(parseSetCookie(recOk));
  assert.equal((await req('/api/admin/overview', { cookie: cookieFull })).status, 200);

  // Reusing same recovery code must fail
  const login3 = await req('/api/auth/login', {
    method: 'POST',
    body: { email: 'admin@example.com', password: 'Admin!StrongPass2026' },
  });
  const cookieP3 = cookiePair(parseSetCookie(login3));
  const csrfP3 = (await login3.json()).csrfToken;
  const recReplay = await req('/api/auth/mfa/verify', {
    method: 'POST',
    cookie: cookieP3,
    csrf: csrfP3,
    body: { code: recCode, useRecoveryCode: true },
  });
  assert.equal(recReplay.status, 401);
});

test('password reset revokes sessions, brute-force locks account, backup succeeds, and account erasure works', async () => {
  const regCarol = await req('/api/auth/register', {
    method: 'POST',
    body: { email: 'carol@example.com', displayName: 'Carol', password: 'Amber!LedgerPass123' },
  });
  assert.equal(regCarol.status, 201);

  // Login Carol
  const login1 = await req('/api/auth/login', {
    method: 'POST',
    body: { email: 'carol@example.com', password: 'Amber!LedgerPass123' },
  });
  assert.equal(login1.status, 200);
  const cookie1 = cookiePair(parseSetCookie(login1));

  // Forgot password & reset
  appCtx.mailer.clearTestOutbox();
  const forgot = await req('/api/auth/forgot-password', {
    method: 'POST',
    body: { email: 'carol@example.com' },
  });
  assert.equal(forgot.status, 200);
  const resetMail = appCtx.mailer.getTestOutbox()[0];
  assert.ok(resetMail, 'Reset email should be queued');
  const resetToken = new URL(resetMail.link).searchParams.get('token');

  const reset = await req('/api/auth/reset-password', {
    method: 'POST',
    body: { token: resetToken, newPassword: 'Quiet!MossPass4567' },
  });
  assert.equal(reset.status, 200);

  // Old session is revoked after password reset
  assert.equal((await req('/api/tasks', { cookie: cookie1 })).status, 401);

  // Brute force lockout after 5 wrong passwords
  for (let i = 0; i < 5; i += 1) {
    const fail = await req('/api/auth/login', {
      method: 'POST',
      body: { email: 'carol@example.com', password: 'Wrong!Password999' },
    });
    assert.equal(fail.status, 401);
  }
  const locked = await req('/api/auth/login', {
    method: 'POST',
    body: { email: 'carol@example.com', password: 'Quiet!MossPass4567' },
  });
  assert.equal(locked.status, 423);

  // Backup snapshot works cleanly
  const backup = createDatabaseBackup(appCtx.db, appCtx.config.backupDir);
  assert.ok(fs.existsSync(backup.path));

  // Delete Bob's account permanently
  const bobLogin = await req('/api/auth/login', {
    method: 'POST',
    body: { email: 'bob@example.com', password: 'Bobs!StrongPassword42' },
  });
  assert.equal(bobLogin.status, 200);
  const bobCookie = cookiePair(parseSetCookie(bobLogin));
  const bobCsrf = (await bobLogin.json()).csrfToken;
  const delRes = await req('/api/account/delete', {
    method: 'POST',
    cookie: bobCookie,
    csrf: bobCsrf,
    body: { currentPassword: 'Bobs!StrongPassword42', confirmation: 'DELETE MY ACCOUNT' },
  });
  assert.equal(delRes.status, 200);
  assert.equal((await req('/api/tasks', { cookie: bobCookie })).status, 401);
});
