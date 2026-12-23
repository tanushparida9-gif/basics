import { apiRequest, loadSession } from './api.js';
import {
  clearNode,
  confirmDialog,
  el,
  formatTimestamp,
  icon,
  initThemeToggles,
  setTheme,
  toast,
} from './ui.js';

initThemeToggles();

document.querySelectorAll('[data-icon]').forEach((node) => {
  clearNode(node);
  node.appendChild(icon(node.dataset.icon, 16));
});

let currentUser = null;

function updateMfaStatusUI() {
  const badge = document.getElementById('mfa-status-badge');
  const startBtn = document.getElementById('mfa-start-btn');
  const disableForm = document.getElementById('mfa-disable-form');
  const setupBox = document.getElementById('mfa-setup-box');

  if (currentUser.mfaEnabled) {
    badge.textContent = 'Enabled';
    badge.className = 'badge badge-positive';
    startBtn.classList.add('hidden');
    setupBox.classList.add('hidden');
    if (currentUser.role !== 'admin') {
      disableForm.classList.remove('hidden');
    } else {
      disableForm.classList.add('hidden');
    }
  } else {
    badge.textContent = 'Not enabled';
    badge.className = 'badge badge-warning';
    startBtn.classList.remove('hidden');
    disableForm.classList.add('hidden');
  }
}

async function loadSessionsList() {
  const host = document.getElementById('sessions-list');
  clearNode(host);
  const data = await apiRequest('/api/account/sessions');
  for (const s of data.sessions || []) {
    host.appendChild(
      el('tr', {}, [
        el('td', { text: s.userAgent ? s.userAgent.slice(0, 48) : 'Unknown client' }),
        el('td', {}, [
          s.isCurrent
            ? el('span', { class: 'badge badge-positive', text: 'Current' })
            : el('span', { class: 'badge', text: s.mfaVerified ? 'Verified' : 'Pending' }),
        ]),
        el('td', { class: 'mono muted', text: formatTimestamp(s.lastSeenAt) }),
        el('td', { class: 'mono muted', text: formatTimestamp(s.expiresAt) }),
        el('td', {}, [
          el('button', {
            type: 'button',
            class: 'btn btn-secondary btn-sm',
            text: s.isCurrent ? 'Sign out' : 'Revoke',
            on: {
              click: async () => {
                try {
                  const res = await apiRequest(`/api/account/sessions/${s.id}`, { method: 'DELETE' });
                  if (res.signedOutCurrent) {
                    window.location.assign('/login');
                    return;
                  }
                  toast('Session revoked.', 'success');
                  await loadSessionsList();
                } catch (err) {
                  toast(err.message, 'error');
                }
              },
            },
          }),
        ]),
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
    window.location.assign('/login?next=/settings');
    return;
  }

  currentUser = session.user;
  document.getElementById('user-email').textContent = currentUser.email;
  if (currentUser.role === 'admin') {
    document.getElementById('admin-nav-link')?.classList.remove('hidden');
  }

  // Mobile sidebar
  document.getElementById('sidebar-toggle')?.addEventListener('click', () => {
    document.getElementById('sidebar').classList.add('open');
    document.getElementById('sidebar-backdrop').classList.add('open');
  });
  document.getElementById('sidebar-backdrop')?.addEventListener('click', () => {
    document.getElementById('sidebar').classList.remove('open');
    document.getElementById('sidebar-backdrop').classList.remove('open');
  });

  // Logout
  document.getElementById('logout-btn')?.addEventListener('click', async () => {
    await apiRequest('/api/auth/logout', { method: 'POST' }).catch(() => {});
    window.location.assign('/login');
  });

  // Profile form
  const profileForm = document.getElementById('profile-form');
  profileForm.displayName.value = currentUser.displayName;
  profileForm.themePreference.value = currentUser.themePreference || 'system';
  profileForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await apiRequest('/api/account/profile', {
        method: 'PATCH',
        body: {
          displayName: profileForm.displayName.value.trim(),
          themePreference: profileForm.themePreference.value,
        },
      });
      if (res.themePreference === 'dark' || res.themePreference === 'light') {
        setTheme(res.themePreference);
      }
      toast('Profile updated.', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  // Password form
  const passwordForm = document.getElementById('password-form');
  passwordForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (passwordForm.newPassword.value !== passwordForm.confirmPassword.value) {
      toast('New passwords do not match.', 'error');
      return;
    }
    try {
      const res = await apiRequest('/api/account/password', {
        method: 'POST',
        body: {
          currentPassword: passwordForm.currentPassword.value,
          newPassword: passwordForm.newPassword.value,
        },
      });
      passwordForm.reset();
      toast(res.message, 'success');
      await loadSessionsList();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  // MFA controls
  updateMfaStatusUI();
  const setupBox = document.getElementById('mfa-setup-box');
  const recoveryBox = document.getElementById('recovery-codes-box');

  document.getElementById('mfa-start-btn').addEventListener('click', async () => {
    try {
      const res = await apiRequest('/api/account/mfa/setup', { method: 'POST' });
      document.getElementById('mfa-qr-img').setAttribute('src', res.qrDataUrl);
      document.getElementById('mfa-manual-secret').textContent = res.manualSecret;
      setupBox.classList.remove('hidden');
      recoveryBox.classList.add('hidden');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  document.getElementById('mfa-confirm-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const form = e.currentTarget;
    try {
      const res = await apiRequest('/api/account/mfa/confirm', {
        method: 'POST',
        body: { code: form.code.value.trim() },
      });
      currentUser.mfaEnabled = true;
      form.reset();
      updateMfaStatusUI();

      const grid = document.getElementById('recovery-grid');
      clearNode(grid);
      for (const code of res.recoveryCodes || []) {
        grid.appendChild(el('div', { text: code }));
      }
      recoveryBox.classList.remove('hidden');
      toast('Multi-factor authentication enabled. Save your recovery codes.', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  document.getElementById('mfa-disable-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const form = e.currentTarget;
    try {
      await apiRequest('/api/account/mfa/disable', {
        method: 'POST',
        body: {
          currentPassword: form.currentPassword.value,
          code: form.code.value.trim(),
        },
      });
      currentUser.mfaEnabled = false;
      form.reset();
      updateMfaStatusUI();
      toast('Multi-factor authentication disabled.', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  // Revoke other sessions
  document.getElementById('revoke-others-btn').addEventListener('click', async () => {
    const ok = await confirmDialog({
      title: 'Revoke other sessions',
      message: 'Every other browser or device signed in to this account will be signed out immediately.',
      confirmLabel: 'Revoke others',
    });
    if (!ok) return;
    try {
      await apiRequest('/api/account/sessions/revoke-others', { method: 'POST' });
      toast('Other sessions signed out.', 'success');
      await loadSessionsList();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  // Privacy consent
  const consentCheckbox = document.getElementById('analytics-consent');
  consentCheckbox.checked = Boolean(currentUser.analyticsConsent);
  document.getElementById('save-consent-btn').addEventListener('click', async () => {
    try {
      await apiRequest('/api/account/consent', {
        method: 'PATCH',
        body: { analyticsConsent: consentCheckbox.checked },
      });
      toast('Privacy preferences saved.', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  // Account deletion
  const deleteForm = document.getElementById('delete-account-form');
  deleteForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await apiRequest('/api/account/delete', {
        method: 'POST',
        body: {
          currentPassword: deleteForm.currentPassword.value,
          confirmation: deleteForm.confirmation.value.trim(),
        },
      });
      window.location.assign('/');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  await loadSessionsList();
}

init();
