import { apiRequest, loadSession } from './api.js';
import {
  clearNode,
  confirmDialog,
  el,
  formatTimestamp,
  icon,
  initThemeToggles,
  toast,
} from './ui.js';

initThemeToggles();

document.querySelectorAll('[data-icon]').forEach((node) => {
  clearNode(node);
  node.appendChild(icon(node.dataset.icon, 16));
});

let currentUser = null;

async function loadOverview() {
  const data = await apiRequest('/api/admin/overview');
  const s = data.stats;
  document.getElementById('adm-users').textContent = String(s.totalUsers);
  document.getElementById('adm-mfa').textContent = String(s.mfaEnabledUsers);
  document.getElementById('adm-sessions').textContent = String(s.activeSessions);
  document.getElementById('adm-alerts').textContent = String(s.securityAlerts24h);
  document.getElementById('adm-verified-note').textContent = `${s.verifiedUsers} email verified`;
  document.getElementById('adm-locked-note').textContent = `${s.lockedUsers} currently locked`;

  const host = document.getElementById('controls-body');
  clearNode(host);
  const c = data.controls;
  const rows = [
    ['Password hashing', c.passwordHashing],
    ['Field-level encryption', c.fieldEncryption],
    ['Strict Content-Security-Policy', c.cspStrict ? 'Active' : 'Inactive'],
    ['Synchronizer CSRF protection', c.csrfSynchronizer ? 'Active' : 'Inactive'],
    ['Admin MFA requirement', c.adminMfaEnforced ? 'Enforced' : 'Optional'],
    ['Secure session cookies', c.secureCookies ? 'Enabled' : 'HTTP dev mode'],
    ['Runtime mode', c.nodeEnv],
  ];
  for (const [label, value] of rows) {
    host.appendChild(el('tr', {}, [el('td', { text: label }), el('td', { class: 'mono', text: value })]));
  }
}

async function loadUsers(q = '') {
  const host = document.getElementById('users-body');
  clearNode(host);
  const qs = q ? `?q=${encodeURIComponent(q)}` : '';
  const data = await apiRequest(`/api/admin/users${qs}`);

  for (const u of data.users || []) {
    const isSelf = u.id === currentUser.id;
    host.appendChild(
      el('tr', {}, [
        el('td', {}, [
          el('div', { text: u.displayName }),
          el('div', { class: 'field-hint mono', text: u.email }),
        ]),
        el('td', {}, [el('span', { class: `badge${u.role === 'admin' ? ' badge-positive' : ''}`, text: u.role })]),
        el('td', {}, [
          el('span', {
            class: `badge ${u.mfaEnabled ? 'badge-positive' : 'badge-warning'}`,
            text: u.mfaEnabled ? 'MFA on' : 'No MFA',
          }),
        ]),
        el('td', {}, [
          u.locked
            ? el('span', { class: 'badge badge-negative', text: 'Locked' })
            : el('span', { class: 'badge', text: u.emailVerified ? 'Active' : 'Unverified' }),
        ]),
        el('td', {}, [
          el('div', { class: 'row-inline' }, [
            el('button', {
              type: 'button',
              class: 'btn btn-secondary btn-sm',
              text: 'Revoke sessions',
              on: {
                click: async () => {
                  const ok = await confirmDialog({
                    title: 'Revoke user sessions',
                    message: `Sign out all active sessions for ${u.email}?`,
                    confirmLabel: 'Revoke',
                  });
                  if (!ok) return;
                  try {
                    await apiRequest(`/api/admin/users/${u.id}/revoke-sessions`, { method: 'POST' });
                    toast('User sessions revoked.', 'success');
                    await loadOverview();
                  } catch (err) {
                    toast(err.message, 'error');
                  }
                },
              },
            }),
            !isSelf
              ? el('button', {
                  type: 'button',
                  class: `btn btn-sm ${u.locked ? 'btn-secondary' : 'btn-danger'}`,
                  text: u.locked ? 'Unlock' : 'Lock',
                  on: {
                    click: async () => {
                      const nextLocked = !u.locked;
                      const ok = await confirmDialog({
                        title: nextLocked ? 'Lock account' : 'Unlock account',
                        message: nextLocked
                          ? `Lock ${u.email} for 60 minutes and terminate all active sessions?`
                          : `Restore sign-in access for ${u.email}?`,
                        confirmLabel: nextLocked ? 'Lock account' : 'Unlock account',
                        danger: nextLocked,
                        requiredWord: nextLocked ? 'CONFIRM' : null,
                      });
                      if (!ok) return;
                      try {
                        await apiRequest(`/api/admin/users/${u.id}/lock`, {
                          method: 'PATCH',
                          body: { locked: nextLocked, minutes: 60, confirmation: 'CONFIRM' },
                        });
                        toast(nextLocked ? 'Account locked.' : 'Account unlocked.', 'success');
                        await Promise.all([loadUsers(document.getElementById('user-search').value.trim()), loadOverview(), loadAuditLogs()]);
                      } catch (err) {
                        toast(err.message, 'error');
                      }
                    },
                  },
                })
              : null,
          ]),
        ]),
      ])
    );
  }
}

async function loadAuditLogs() {
  const host = document.getElementById('audit-body');
  clearNode(host);
  const outcome = document.getElementById('audit-outcome').value;
  const event = document.getElementById('audit-event').value.trim();
  const params = new URLSearchParams();
  if (outcome) params.set('outcome', outcome);
  if (event) params.set('event', event);
  const data = await apiRequest(`/api/admin/audit-logs?${params.toString()}`);

  const logs = data.logs || [];
  if (logs.length === 0) {
    host.appendChild(el('tr', {}, [el('td', { colspan: '5', class: 'muted', text: 'No matching audit events.' })]));
    return;
  }

  for (const log of logs) {
    const badgeCls = log.outcome === 'success' ? 'badge-positive' : log.outcome === 'denied' ? 'badge-negative' : 'badge-warning';
    host.appendChild(
      el('tr', {}, [
        el('td', { class: 'mono muted', text: formatTimestamp(log.createdAt) }),
        el('td', { class: 'mono', text: log.eventType }),
        el('td', {}, [el('span', { class: `badge ${badgeCls}`, text: log.outcome })]),
        el('td', { text: log.actorEmail }),
        el('td', { class: 'mono muted', text: log.ipHash || '—' }),
      ])
    );
  }
}

async function init() {
  let session;
  try {
    session = await loadSession();
  } catch {
    window.location.assign('/login');
    return;
  }
  if (session.mfaPending) {
    window.location.assign('/mfa');
    return;
  }
  if (!session.authenticated) {
    window.location.assign('/login?next=/admin');
    return;
  }

  currentUser = session.user;
  document.getElementById('user-email').textContent = currentUser.email;

  document.getElementById('sidebar-toggle')?.addEventListener('click', () => {
    document.getElementById('sidebar').classList.add('open');
    document.getElementById('sidebar-backdrop').classList.add('open');
  });
  document.getElementById('sidebar-backdrop')?.addEventListener('click', () => {
    document.getElementById('sidebar').classList.remove('open');
    document.getElementById('sidebar-backdrop').classList.remove('open');
  });
  document.getElementById('logout-btn')?.addEventListener('click', async () => {
    await apiRequest('/api/auth/logout', { method: 'POST' }).catch(() => {});
    window.location.assign('/login');
  });

  const guardNotice = document.getElementById('admin-guard-notice');
  const adminContent = document.getElementById('admin-content');

  try {
    await loadOverview();
  } catch (err) {
    guardNotice.textContent = err.message;
    guardNotice.classList.remove('hidden');
    adminContent.classList.add('hidden');
    return;
  }

  document.getElementById('user-search').addEventListener('input', (e) => {
    loadUsers(e.currentTarget.value.trim());
  });
  document.getElementById('audit-outcome').addEventListener('change', loadAuditLogs);
  document.getElementById('audit-event').addEventListener('input', loadAuditLogs);

  document.getElementById('backup-btn').addEventListener('click', async () => {
    const ok = await confirmDialog({
      title: 'Create database backup',
      message: 'This writes a consistent SQLite snapshot to the restricted backups directory outside public/.',
      confirmLabel: 'Create backup',
      requiredWord: 'BACKUP',
    });
    if (!ok) return;
    try {
      const res = await apiRequest('/api/admin/backup', {
        method: 'POST',
        body: { confirmation: 'BACKUP' },
      });
      toast(`Backup created: ${res.filename}`, 'success');
      await loadAuditLogs();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  await Promise.all([loadUsers(), loadAuditLogs()]);
}

init();
