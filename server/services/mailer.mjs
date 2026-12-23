import fs from 'node:fs';
import path from 'node:path';

/**
 * Email delivery service.
 * - In development/test: writes emails to a restricted local outbox directory outside public/.
 * - In production: integrate your SMTP transport (e.g. nodemailer) via SMTP_* env vars.
 * Tokens are NEVER returned in API responses.
 */
export function createMailer(config) {
  const outboxMessages = [];

  function writeToOutbox(message) {
    if (config.isTest) {
      outboxMessages.push(message);
      return;
    }
    fs.mkdirSync(config.mailOutboxDir, { recursive: true, mode: 0o700 });
    const file = path.join(config.mailOutboxDir, `${Date.now()}-${Math.random().toString(36).slice(2, 8)}.json`);
    fs.writeFileSync(file, JSON.stringify(message, null, 2), { mode: 0o600 });
  }

  function sendVerificationEmail({ to, token }) {
    const link = `${config.appOrigin}/verify-email?token=${encodeURIComponent(token)}`;
    const msg = {
      to,
      subject: 'Verify your Daybook email address',
      text: `Confirm your email address by visiting:\n${link}\n\nThis link expires in 24 hours.`,
      link,
      sentAt: new Date().toISOString(),
    };
    if (!config.isProduction || !config.smtp.host) {
      writeToOutbox(msg);
      if (!config.isTest) {
        console.info(`[mail] Verification email queued in local outbox for account`);
      }
      return { delivered: true, transport: 'outbox' };
    }
    // Production SMTP integration hook — configure a TLS SMTP provider before launch
    writeToOutbox({ ...msg, note: 'SMTP transport not configured; stored in restricted outbox.' });
    return { delivered: false, transport: 'outbox' };
  }

  function sendPasswordResetEmail({ to, token }) {
    const link = `${config.appOrigin}/reset-password?token=${encodeURIComponent(token)}`;
    const msg = {
      to,
      subject: 'Reset your Daybook password',
      text: `Reset your password by visiting:\n${link}\n\nThis link expires in 30 minutes. If you did not request this, ignore this message.`,
      link,
      sentAt: new Date().toISOString(),
    };
    if (!config.isProduction || !config.smtp.host) {
      writeToOutbox(msg);
      if (!config.isTest) {
        console.info(`[mail] Password reset email queued in local outbox`);
      }
      return { delivered: true, transport: 'outbox' };
    }
    writeToOutbox({ ...msg, note: 'SMTP transport not configured; stored in restricted outbox.' });
    return { delivered: false, transport: 'outbox' };
  }

  return {
    sendVerificationEmail,
    sendPasswordResetEmail,
    getTestOutbox: () => outboxMessages.slice(),
    clearTestOutbox: () => {
      outboxMessages.length = 0;
    },
  };
}
