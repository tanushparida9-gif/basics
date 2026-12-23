import { apiRequest, loadSession } from './api.js';
import { initThemeToggles, setTheme } from './ui.js';

initThemeToggles();

const page = document.body.dataset.authPage;

function showNotice(el, message, variant = 'error') {
  if (!el) return;
  el.textContent = message;
  el.className = `notice notice-${variant}`;
  el.classList.remove('hidden');
}

function hideNotice(el) {
  if (!el) return;
  el.classList.add('hidden');
  el.textContent = '';
}

function safeNextParam() {
  const raw = new URLSearchParams(window.location.search).get('next') || '';
  if (raw.startsWith('/') && !raw.startsWith('//') && !raw.includes('\\')) {
    return raw;
  }
  return '/app';
}

function bindPasswordChecklist(input, listEl) {
  if (!input || !listEl) return;
  const rules = [
    ['len', (v) => v.length >= 12],
    ['mix', (v) => [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(v)).length >= 3 || (v.length >= 16 && [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(v)).length >= 2)],
  ];
  const update = () => {
    for (const [id, check] of rules) {
      const li = listEl.querySelector(`[data-rule="${id}"]`);
      if (li) li.classList.toggle('met', check(input.value));
    }
  };
  input.addEventListener('input', update);
  update();
}

async function init() {
  const notice = document.getElementById('form-notice');

  if (page === 'login') {
    const form = document.getElementById('login-form');
    const submitBtn = document.getElementById('submit-btn');
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      hideNotice(notice);
      submitBtn.disabled = true;
      try {
        const res = await apiRequest('/api/auth/login', {
          method: 'POST',
          body: {
            email: form.email.value.trim(),
            password: form.password.value,
            next: safeNextParam(),
          },
        });
        if (res.user?.themePreference === 'dark' || res.user?.themePreference === 'light') {
          setTheme(res.user.themePreference);
        }
        window.location.assign(res.redirectTo || '/app');
      } catch (err) {
        showNotice(notice, err.message, 'error');
      } finally {
        submitBtn.disabled = false;
      }
    });
  }

  if (page === 'register') {
    const form = document.getElementById('register-form');
    const submitBtn = document.getElementById('submit-btn');
    bindPasswordChecklist(form.password, document.getElementById('password-rules'));
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      hideNotice(notice);
      if (form.password.value !== form.confirmPassword.value) {
        showNotice(notice, 'Passwords do not match.', 'error');
        return;
      }
      submitBtn.disabled = true;
      try {
        const res = await apiRequest('/api/auth/register', {
          method: 'POST',
          body: {
            displayName: form.displayName.value.trim(),
            email: form.email.value.trim(),
            password: form.password.value,
            analyticsConsent: form.analyticsConsent.checked,
          },
        });
        showNotice(notice, `${res.message} In local development, open data/outbox/ to view your verification link.`, 'success');
        form.reset();
      } catch (err) {
        showNotice(notice, err.message, 'error');
      } finally {
        submitBtn.disabled = false;
      }
    });
  }

  if (page === 'mfa') {
    const session = await loadSession();
    if (!session.mfaPending) {
      window.location.assign(session.authenticated ? '/app' : '/login');
      return;
    }
    const form = document.getElementById('mfa-form');
    const submitBtn = document.getElementById('submit-btn');
    const toggleBtn = document.getElementById('toggle-recovery');
    const codeLabel = document.getElementById('code-label');
    const codeInput = form.code;
    let useRecovery = false;

    toggleBtn.addEventListener('click', () => {
      useRecovery = !useRecovery;
      codeLabel.textContent = useRecovery ? 'Recovery code' : '6-digit verification code';
      codeInput.placeholder = useRecovery ? 'XXXX-XXXX' : '123456';
      codeInput.setAttribute('inputmode', useRecovery ? 'text' : 'numeric');
      toggleBtn.textContent = useRecovery ? 'Use authenticator app instead' : 'Use a recovery code instead';
      codeInput.value = '';
      codeInput.focus();
    });

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      hideNotice(notice);
      submitBtn.disabled = true;
      try {
        const res = await apiRequest('/api/auth/mfa/verify', {
          method: 'POST',
          body: { code: codeInput.value.trim(), useRecoveryCode: useRecovery },
        });
        window.location.assign(res.redirectTo || '/app');
      } catch (err) {
        showNotice(notice, err.message, 'error');
      } finally {
        submitBtn.disabled = false;
      }
    });
  }

  if (page === 'verify-email') {
    const token = new URLSearchParams(window.location.search).get('token');
    const status = document.getElementById('verify-status');
    if (!token) {
      showNotice(status, 'No verification token found in this link.', 'error');
      return;
    }
    try {
      const res = await apiRequest('/api/auth/verify-email', {
        method: 'POST',
        body: { token },
      });
      showNotice(status, res.message, 'success');
    } catch (err) {
      showNotice(status, err.message, 'error');
    }
  }

  if (page === 'forgot-password') {
    const form = document.getElementById('forgot-form');
    const submitBtn = document.getElementById('submit-btn');
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      hideNotice(notice);
      submitBtn.disabled = true;
      try {
        const res = await apiRequest('/api/auth/forgot-password', {
          method: 'POST',
          body: { email: form.email.value.trim() },
        });
        showNotice(notice, res.message, 'success');
      } catch (err) {
        showNotice(notice, err.message, 'error');
      } finally {
        submitBtn.disabled = false;
      }
    });
  }

  if (page === 'reset-password') {
    const token = new URLSearchParams(window.location.search).get('token') || '';
    const form = document.getElementById('reset-form');
    const submitBtn = document.getElementById('submit-btn');
    if (!token) {
      showNotice(notice, 'No password reset token found in this link.', 'error');
      submitBtn.disabled = true;
      return;
    }
    bindPasswordChecklist(form.newPassword, document.getElementById('password-rules'));
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      hideNotice(notice);
      if (form.newPassword.value !== form.confirmPassword.value) {
        showNotice(notice, 'Passwords do not match.', 'error');
        return;
      }
      submitBtn.disabled = true;
      try {
        const res = await apiRequest('/api/auth/reset-password', {
          method: 'POST',
          body: { token, newPassword: form.newPassword.value },
        });
        showNotice(notice, res.message, 'success');
        form.reset();
      } catch (err) {
        showNotice(notice, err.message, 'error');
      } finally {
        submitBtn.disabled = false;
      }
    });
  }
}

init();
