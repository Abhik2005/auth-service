import { apiRequest } from './api.js';
import { initInspector } from './inspector.js';
import { clearAuthSession, setAuthSession, setMfaChallenge, state } from './state.js';
import { loginWithPasskey, registerPasskey } from './webauthn.js';

const feedbackBanner = document.getElementById('feedback-banner');

function showFeedback(kind, message) {
  feedbackBanner.className = `feedback-region feedback-${kind}`;
  feedbackBanner.textContent = message;
  feedbackBanner.hidden = false;
}

function setBusy(btn, busy, busyLabel = 'Working...') {
  if (!btn) return;
  if (busy) {
    btn.dataset.originalLabel = btn.textContent;
    btn.textContent = busyLabel;
    btn.disabled = true;
  } else {
    btn.textContent = btn.dataset.originalLabel || btn.textContent;
    btn.disabled = btn.dataset.requiresAuth === 'true' ? !state.accessToken : false;
  }
}

function wireTabs() {
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

  function activateTab(tab, focusTab = false) {
    tabs.forEach((t) => {
      const active = t === tab;
      t.setAttribute('aria-selected', String(active));
      t.tabIndex = active ? 0 : -1;
    });
    const targetId = tab.getAttribute('aria-controls');
    panels.forEach((p) => {
      p.hidden = p.id !== targetId;
    });
    if (focusTab) tab.focus();
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => activateTab(tab));
    tab.addEventListener('keydown', (event) => {
      let next;
      if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
      else if (event.key === 'ArrowLeft') next = (index - 1 + tabs.length) % tabs.length;
      else if (event.key === 'Home') next = 0;
      else if (event.key === 'End') next = tabs.length - 1;
      else return;
      event.preventDefault();
      activateTab(tabs[next], true);
    });
  });
}

function wirePasswordToggles() {
  document.querySelectorAll('[data-toggle-password]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const input = document.getElementById(btn.dataset.togglePassword);
      if (!input) return;
      const reveal = input.type === 'password';
      input.type = reveal ? 'text' : 'password';
      btn.textContent = reveal ? 'Hide' : 'Show';
      btn.setAttribute('aria-pressed', String(reveal));
      btn.setAttribute('aria-label', reveal ? 'Hide password' : 'Show password');
    });
  });
}

async function refreshTelemetry({ target = 'all' } = {}) {
  const healthBtn = document.getElementById('btn-check-health');
  const healthText = document.getElementById('status-health');
  const readyBtn = document.getElementById('btn-check-ready');
  const readyText = document.getElementById('status-ready');
  const jwksBtn = document.getElementById('btn-inspect-jwks');
  const jwksText = document.getElementById('status-jwks');

  if (target === 'all' || target === 'health') {
    try {
      const res =
        target === 'health'
          ? await apiRequest('GET', '/api/health')
          : await fetch('/api/health').then((r) => r.json());
      const ok = res?.status === 'ok';
      healthText.textContent = ok ? 'Health: OK' : 'Health: Degraded';
      healthBtn.className = `pill pill-btn ${ok ? 'pill-ok' : 'pill-err'}`;
    } catch {
      healthText.textContent = 'Health: Error';
      healthBtn.className = 'pill pill-btn pill-err';
    }
  }

  if (target === 'all' || target === 'ready') {
    try {
      const res =
        target === 'ready'
          ? await apiRequest('GET', '/api/health/ready')
          : await fetch('/api/health/ready').then((r) => r.json());
      const ready = Boolean(res?.ready);
      readyText.textContent = ready ? 'Stores: Ready' : 'Stores: Not Ready';
      readyBtn.className = `pill pill-btn ${ready ? 'pill-ok' : 'pill-err'}`;
    } catch {
      readyText.textContent = 'Stores: Error';
      readyBtn.className = 'pill pill-btn pill-err';
    }
  }

  if (target === 'all' || target === 'jwks') {
    try {
      const jwks =
        target === 'jwks'
          ? await apiRequest('GET', '/.well-known/jwks.json')
          : await fetch('/.well-known/jwks.json').then((r) => r.json());
      const count = Array.isArray(jwks?.keys) ? jwks.keys.length : 0;
      jwksText.textContent = count > 0 ? `JWKS: ${count} Key` : 'JWKS: HS256 Mode';
      jwksBtn.className = `pill pill-btn ${count > 0 ? 'pill-ok' : 'pill-neutral'}`;
    } catch {
      jwksText.textContent = 'JWKS: Unavailable';
      jwksBtn.className = 'pill pill-btn pill-warn';
    }
  }
}

async function refreshOAuthProviders() {
  const container = document.getElementById('oauth-providers-list');
  try {
    const res = await fetch('/api/auth/oauth/providers').then((r) => r.json());
    const providers = res?.data?.providers || [];
    if (providers.length === 0) {
      const p = document.createElement('p');
      p.className = 'empty-note';
      p.textContent =
        'No external OAuth2 providers configured in OAUTH_PROVIDERS (local + passkey mode active).';
      container.replaceChildren(p);
      return;
    }

    const buttons = providers.map((provider) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-secondary btn-sm';
      btn.textContent = `Start ${provider} OAuth`;
      btn.addEventListener('click', async () => {
        try {
          await apiRequest('GET', `/api/auth/oauth/${encodeURIComponent(provider)}/start`);
          showFeedback('info', `Fetched ${provider} authorization URL in HTTP Wire Trace.`);
        } catch (err) {
          showFeedback('error', err.message);
        }
      });
      return btn;
    });
    container.replaceChildren(...buttons);
  } catch {
    const p = document.createElement('p');
    p.className = 'empty-note';
    p.textContent = 'Unable to load OAuth2 providers.';
    container.replaceChildren(p);
  }
}

function renderProfileSummary(user) {
  const container = document.getElementById('profile-summary');
  const mfaPill = document.getElementById('mfa-status-pill');
  if (!user) {
    const p = document.createElement('p');
    p.className = 'empty-note';
    p.textContent = 'Sign in to load your profile claims and verification status.';
    container.replaceChildren(p);
    mfaPill.textContent = 'Sign in to inspect MFA';
    mfaPill.className = 'pill pill-neutral';
    return;
  }

  const mfaEnabled = Boolean(user.mfa?.enabled);
  mfaPill.textContent = mfaEnabled ? 'MFA: Enabled' : 'MFA: Disabled';
  mfaPill.className = `pill ${mfaEnabled ? 'pill-ok' : 'pill-warn'}`;

  const fields = [
    ['Email', user.email || '--'],
    ['Role', user.role || 'user'],
    ['Email Verified', user.emailVerified ? 'Verified' : 'Unverified'],
    ['MFA (TOTP)', mfaEnabled ? 'Enabled' : 'Disabled'],
  ];

  const items = fields.map(([label, value]) => {
    const box = document.createElement('div');
    box.className = 'kv-item';
    const k = document.createElement('span');
    k.className = 'kv-label';
    k.textContent = label;
    const v = document.createElement('span');
    v.className = 'mono-val';
    v.textContent = value;
    box.append(k, v);
    return box;
  });

  container.replaceChildren(...items);
}

async function loadProfile() {
  const res = await apiRequest('GET', '/api/auth/me', { auth: true });
  state.user = res.data?.user || null;
  renderProfileSummary(state.user);
}

async function loadSessions() {
  const list = document.getElementById('sessions-list');
  const res = await apiRequest('GET', '/api/auth/sessions', { auth: true });
  const sessions = res.data?.sessions || [];
  if (sessions.length === 0) {
    const p = document.createElement('p');
    p.className = 'empty-note';
    p.textContent = 'No active sessions found.';
    list.replaceChildren(p);
    return;
  }

  const rows = sessions.map((session) => {
    const row = document.createElement('div');
    row.className = 'list-row';
    const main = document.createElement('div');
    main.className = 'list-main';

    const title = document.createElement('span');
    title.className = 'list-title';
    title.textContent = session.userAgent || 'Unknown client';

    const sub = document.createElement('span');
    sub.className = 'list-sub';
    sub.textContent = `${session.ip || 'no-ip'} · expires ${new Date(session.expiresAt).toLocaleString()}`;

    main.append(title, sub);

    const actions = document.createElement('div');
    actions.className = 'inline-controls';
    if (session.current) {
      const badge = document.createElement('span');
      badge.className = 'pill pill-ok';
      badge.textContent = 'Current';
      actions.append(badge);
    }

    const revokeBtn = document.createElement('button');
    revokeBtn.type = 'button';
    revokeBtn.className = 'btn btn-secondary btn-xs';
    revokeBtn.textContent = 'Revoke';
    revokeBtn.addEventListener('click', async () => {
      try {
        await apiRequest('DELETE', `/api/auth/sessions/${encodeURIComponent(session.id)}`, { auth: true });
        showFeedback('success', 'Session revoked.');
        await loadSessions();
      } catch (err) {
        showFeedback('error', err.message);
      }
    });
    actions.append(revokeBtn);

    row.append(main, actions);
    return row;
  });

  list.replaceChildren(...rows);
}

async function loadPasskeys() {
  const list = document.getElementById('passkeys-list');
  const res = await apiRequest('GET', '/api/auth/webauthn/credentials', { auth: true });
  const credentials = res.data?.credentials || [];
  if (credentials.length === 0) {
    const p = document.createElement('p');
    p.className = 'empty-note';
    p.textContent = 'No passkeys registered for this account yet.';
    list.replaceChildren(p);
    return;
  }

  const rows = credentials.map((cred) => {
    const row = document.createElement('div');
    row.className = 'list-row';
    const main = document.createElement('div');
    main.className = 'list-main';

    const title = document.createElement('span');
    title.className = 'list-title';
    title.textContent = cred.name || 'Passkey';

    const sub = document.createElement('span');
    sub.className = 'list-sub';
    sub.textContent = `id: ${cred.id.slice(0, 18)}... · added ${new Date(cred.createdAt).toLocaleDateString()}`;

    main.append(title, sub);

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn btn-danger btn-xs';
    delBtn.textContent = 'Remove';
    delBtn.addEventListener('click', async () => {
      try {
        await apiRequest('DELETE', `/api/auth/webauthn/credentials/${encodeURIComponent(cred.id)}`, {
          auth: true,
        });
        showFeedback('success', 'Passkey credential removed.');
        await loadPasskeys();
      } catch (err) {
        showFeedback('error', err.message);
      }
    });

    row.append(main, delBtn);
    return row;
  });

  list.replaceChildren(...rows);
}

async function loadAuditLogs() {
  const list = document.getElementById('audit-list');
  const eventFilter = document.getElementById('audit-event-filter').value.trim();
  const query = eventFilter ? `?event=${encodeURIComponent(eventFilter)}&limit=20` : '?limit=20';
  const res = await apiRequest('GET', `/api/auth/audit-logs${query}`, { auth: true });
  const logs = res.data?.logs || [];

  if (logs.length === 0) {
    const p = document.createElement('p');
    p.className = 'empty-note';
    p.textContent = 'No matching audit log events recorded.';
    list.replaceChildren(p);
    return;
  }

  const rows = logs.map((entry) => {
    const row = document.createElement('div');
    row.className = 'list-row';
    const main = document.createElement('div');
    main.className = 'list-main';

    const title = document.createElement('span');
    title.className = 'list-title mono-val';
    title.textContent = entry.event;

    const sub = document.createElement('span');
    sub.className = 'list-sub';
    sub.textContent = `${new Date(entry.createdAt).toLocaleString()} · ${entry.ip || 'unknown-ip'}`;

    main.append(title, sub);

    const status = document.createElement('span');
    const isFailure =
      String(entry.event || '').includes('fail') || String(entry.event || '').includes('lock');
    status.className = `pill ${isFailure ? 'pill-warn' : 'pill-info'}`;
    status.textContent = entry.metadata?.reason || entry.metadata?.role || 'recorded';

    row.append(main, status);
    return row;
  });

  list.replaceChildren(...rows);
}

function wireAuthForms() {
  const modeLoginBtn = document.getElementById('mode-login-btn');
  const modeRegisterBtn = document.getElementById('mode-register-btn');
  const loginForm = document.getElementById('form-login');
  const registerForm = document.getElementById('form-register');
  const authHeading = document.getElementById('auth-card-heading');
  const authDesc = document.getElementById('auth-card-desc');
  const mfaBox = document.getElementById('mfa-challenge-box');

  function setMode(mode) {
    const isLogin = mode === 'login';
    modeLoginBtn.classList.toggle('is-active', isLogin);
    modeLoginBtn.setAttribute('aria-pressed', String(isLogin));
    modeRegisterBtn.classList.toggle('is-active', !isLogin);
    modeRegisterBtn.setAttribute('aria-pressed', String(!isLogin));
    loginForm.hidden = !isLogin;
    registerForm.hidden = isLogin;
    authHeading.textContent = isLogin ? 'Sign In' : 'Create Account';
    authDesc.textContent = isLogin
      ? 'Authenticate with email & password, TOTP challenge, or WebAuthn passkey.'
      : 'Register a new user with Argon2id hashing and receive an immediate access token.';
  }

  modeLoginBtn.addEventListener('click', () => setMode('login'));
  modeRegisterBtn.addEventListener('click', () => setMode('register'));

  loginForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const submitBtn = document.getElementById('btn-login-submit');
    const data = Object.fromEntries(new FormData(loginForm));
    setBusy(submitBtn, true, 'Signing in...');
    try {
      const res = await apiRequest('POST', '/api/auth/login', { body: data });
      if (res.data?.mfaRequired) {
        setMfaChallenge(res.data.mfaToken);
        mfaBox.hidden = false;
        document.getElementById('mfa-login-code').focus();
        showFeedback('info', 'MFA challenge required. Enter your 6-digit TOTP code below.');
      } else {
        mfaBox.hidden = true;
        setAuthSession({ accessToken: res.data?.accessToken, user: res.data?.user });
        renderProfileSummary(res.data?.user);
        showFeedback('success', `Authenticated as ${res.data?.user?.email}.`);
      }
    } catch (err) {
      showFeedback('error', err.message);
    } finally {
      setBusy(submitBtn, false);
    }
  });

  registerForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const submitBtn = document.getElementById('btn-register-submit');
    const data = Object.fromEntries(new FormData(registerForm));
    setBusy(submitBtn, true, 'Creating...');
    try {
      const res = await apiRequest('POST', '/api/auth/register', { body: data });
      mfaBox.hidden = true;
      setAuthSession({ accessToken: res.data?.accessToken, user: res.data?.user });
      renderProfileSummary(res.data?.user);
      showFeedback('success', `Registered and signed in as ${res.data?.user?.email}.`);
    } catch (err) {
      showFeedback('error', err.message);
    } finally {
      setBusy(submitBtn, false);
    }
  });

  document.getElementById('form-mfa-login').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!state.mfaToken) return;
    const code = document.getElementById('mfa-login-code').value.trim();
    try {
      const res = await apiRequest('POST', '/api/auth/login/mfa', {
        body: { mfaToken: state.mfaToken, code },
      });
      mfaBox.hidden = true;
      document.getElementById('form-mfa-login').reset();
      setAuthSession({ accessToken: res.data?.accessToken, user: res.data?.user });
      renderProfileSummary(res.data?.user);
      showFeedback('success', 'MFA verified and session issued.');
    } catch (err) {
      showFeedback('error', err.message);
    }
  });

  document.getElementById('btn-mfa-cancel').addEventListener('click', () => {
    mfaBox.hidden = true;
    setMfaChallenge(null);
  });

  document.getElementById('btn-passkey-login').addEventListener('click', async () => {
    const email = document.getElementById('login-email').value.trim();
    const btn = document.getElementById('btn-passkey-login');
    setBusy(btn, true, 'Waiting for Passkey...');
    try {
      const res = await loginWithPasskey(email);
      renderProfileSummary(res.data?.user);
      showFeedback('success', `Signed in with passkey as ${res.data?.user?.email}.`);
    } catch (err) {
      showFeedback('error', err.message);
    } finally {
      setBusy(btn, false);
    }
  });

  document.getElementById('btn-quick-refresh').addEventListener('click', async () => {
    const btn = document.getElementById('btn-quick-refresh');
    setBusy(btn, true, 'Refreshing...');
    try {
      const res = await apiRequest('POST', '/api/auth/refresh', { csrf: true });
      setAuthSession({ accessToken: res.data?.accessToken, user: res.data?.user });
      renderProfileSummary(res.data?.user);
      showFeedback('success', 'Rotated refresh cookie and issued new access token.');
    } catch (err) {
      showFeedback('error', err.message);
    } finally {
      setBusy(btn, false);
    }
  });

  document.getElementById('btn-quick-logout').addEventListener('click', async () => {
    try {
      await apiRequest('POST', '/api/auth/logout', { csrf: true, body: {} });
      clearAuthSession();
      renderProfileSummary(null);
      showFeedback('info', 'Logged out and cleared refresh cookie.');
    } catch (err) {
      showFeedback('error', err.message);
    }
  });
}

function wireSimpleForm(formId, method, path, { auth = false, onSuccess, reset = false } = {}) {
  const form = document.getElementById(formId);
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const submitBtn = form.querySelector('button[type="submit"]');
    const body = Object.fromEntries(new FormData(form));
    setBusy(submitBtn, true);
    try {
      const res = await apiRequest(method, path, { auth, body });
      if (reset) form.reset();
      if (onSuccess) {
        await onSuccess(res);
      } else {
        showFeedback('success', res?.data?.message || `${method} ${path} succeeded.`);
      }
    } catch (err) {
      showFeedback('error', err.message);
    } finally {
      setBusy(submitBtn, false);
    }
  });
}

function wireSecondaryFlows() {
  wireSimpleForm('form-verify-email', 'POST', '/api/auth/verify-email', { reset: true });
  wireSimpleForm('form-resend-verification', 'POST', '/api/auth/resend-verification');
  wireSimpleForm('form-forgot-password', 'POST', '/api/auth/forgot-password');
  wireSimpleForm('form-reset-password', 'POST', '/api/auth/reset-password', { reset: true });
  wireSimpleForm('form-change-email', 'POST', '/api/auth/change-email', { auth: true, reset: true });
  wireSimpleForm('form-confirm-email-change', 'POST', '/api/auth/confirm-email-change', {
    reset: true,
    onSuccess: async (res) => {
      clearAuthSession();
      renderProfileSummary(null);
      showFeedback('success', res?.data?.message || 'Email changed. Please sign in again.');
    },
  });

  wireSimpleForm('form-mfa-setup', 'POST', '/api/auth/mfa/setup', {
    auth: true,
    reset: true,
    onSuccess: (res) => {
      const box = document.getElementById('mfa-secret-box');
      document.getElementById('mfa-secret-val').textContent = res.data?.secret || '';
      document.getElementById('mfa-uri-val').textContent = res.data?.otpauthUrl || '';
      document.getElementById('mfa-backup-codes').hidden = true;
      box.hidden = false;
      showFeedback('info', 'TOTP secret generated. Confirm with a 6-digit code to activate MFA.');
    },
  });

  wireSimpleForm('form-mfa-confirm', 'POST', '/api/auth/mfa/confirm', {
    auth: true,
    reset: true,
    onSuccess: async (res) => {
      const codes = res.data?.backupCodes || [];
      if (codes.length > 0) {
        const list = document.getElementById('mfa-backup-list');
        list.replaceChildren(
          ...codes.map((c) => {
            const chip = document.createElement('span');
            chip.className = 'code-chip';
            chip.textContent = c;
            return chip;
          }),
        );
        document.getElementById('mfa-backup-codes').hidden = false;
      }
      await loadProfile();
      showFeedback('success', 'MFA enabled. Store your recovery codes safely.');
    },
  });

  wireSimpleForm('form-mfa-disable', 'POST', '/api/auth/mfa/disable', {
    auth: true,
    reset: true,
    onSuccess: async (res) => {
      clearAuthSession();
      renderProfileSummary(null);
      showFeedback('info', res?.data?.message || 'MFA disabled. Sign in again.');
    },
  });

  document.getElementById('btn-copy-totp').addEventListener('click', async () => {
    const val = document.getElementById('mfa-secret-val').textContent;
    if (!val) return;
    await navigator.clipboard.writeText(val);
    showFeedback('info', 'Copied TOTP Base32 secret.');
  });

  document.getElementById('form-passkey-register').addEventListener('submit', async (event) => {
    event.preventDefault();
    const btn = event.target.querySelector('button[type="submit"]');
    const name = document.getElementById('passkey-name').value.trim();
    setBusy(btn, true, 'Registering...');
    try {
      await registerPasskey(name);
      showFeedback('success', 'Passkey registered.');
      await loadPasskeys();
    } catch (err) {
      showFeedback('error', err.message);
    } finally {
      setBusy(btn, false);
    }
  });

  wireSimpleForm('form-change-password', 'POST', '/api/auth/change-password', {
    auth: true,
    reset: true,
    onSuccess: (res) => {
      clearAuthSession();
      renderProfileSummary(null);
      showFeedback('info', res?.data?.message || 'Password updated; signed out all sessions.');
    },
  });

  wireSimpleForm('form-delete-account', 'DELETE', '/api/auth/me', {
    auth: true,
    reset: true,
    onSuccess: () => {
      clearAuthSession();
      renderProfileSummary(null);
      showFeedback('info', 'Account deleted.');
    },
  });

  document
    .getElementById('btn-check-health')
    .addEventListener('click', () => refreshTelemetry({ target: 'health' }));
  document
    .getElementById('btn-check-ready')
    .addEventListener('click', () => refreshTelemetry({ target: 'ready' }));
  document
    .getElementById('btn-inspect-jwks')
    .addEventListener('click', () => refreshTelemetry({ target: 'jwks' }));
  document.getElementById('btn-refresh-oauth').addEventListener('click', refreshOAuthProviders);
  document
    .getElementById('btn-fetch-me')
    .addEventListener('click', () => loadProfile().catch((e) => showFeedback('error', e.message)));
  document
    .getElementById('btn-load-sessions')
    .addEventListener('click', () => loadSessions().catch((e) => showFeedback('error', e.message)));
  document
    .getElementById('btn-load-passkeys')
    .addEventListener('click', () => loadPasskeys().catch((e) => showFeedback('error', e.message)));
  document
    .getElementById('btn-load-audit')
    .addEventListener('click', () => loadAuditLogs().catch((e) => showFeedback('error', e.message)));
}

wireTabs();
wirePasswordToggles();
initInspector({ onFeedback: showFeedback });
wireAuthForms();
wireSecondaryFlows();
refreshTelemetry({ target: 'all' });
refreshOAuthProviders();
