import { readCookie } from './api.js';
import { clearAuthSession, clearTraces, selectTrace, state, subscribe } from './state.js';

function decodeBase64UrlJson(segment) {
  const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), '=');
  const bytes = Uint8Array.from(atob(padded), (ch) => ch.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(bytes));
}

export function decodeJwtParts(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    return {
      header: decodeBase64UrlJson(parts[0]),
      payload: decodeBase64UrlJson(parts[1]),
    };
  } catch {
    return null;
  }
}

function formatTtl(expSeconds) {
  if (!expSeconds) return '--';
  const remaining = Math.floor(expSeconds - Date.now() / 1000);
  if (remaining <= 0) return 'Expired';
  const mins = Math.floor(remaining / 60);
  const secs = remaining % 60;
  return mins > 0 ? `${mins}m ${String(secs).padStart(2, '0')}s` : `${secs}s`;
}

function buildClaimsTable(decoded) {
  const table = document.createElement('table');
  table.className = 'kv-table';
  const tbody = document.createElement('tbody');

  const rows = [
    ['sub', decoded.payload.sub ?? '--'],
    ['role', decoded.payload.role ?? '--'],
    ['sid', decoded.payload.sid ?? '--'],
    ['iss', decoded.payload.iss ?? '--'],
    [
      'aud',
      Array.isArray(decoded.payload.aud) ? decoded.payload.aud.join(', ') : (decoded.payload.aud ?? '--'),
    ],
    ['alg', decoded.header.alg ?? '--'],
    ['kid', decoded.header.kid ?? '--'],
  ];

  for (const [key, val] of rows) {
    const tr = document.createElement('tr');
    const th = document.createElement('th');
    th.scope = 'row';
    th.textContent = key;
    const td = document.createElement('td');
    td.textContent = String(val);
    tr.append(th, td);
    tbody.append(tr);
  }

  table.append(tbody);
  return table;
}

export function initInspector({ onFeedback }) {
  const authPill = document.getElementById('session-auth-pill');
  const ttlPill = document.getElementById('jwt-ttl-pill');
  const csrfPill = document.getElementById('csrf-sync-pill');
  const claimsContainer = document.getElementById('jwt-claims-container');
  const copyJwtBtn = document.getElementById('btn-copy-jwt');
  const clearJwtBtn = document.getElementById('btn-clear-jwt');
  const logoutBtn = document.getElementById('btn-quick-logout');

  const traceMeta = document.getElementById('trace-meta');
  const traceMethod = document.getElementById('trace-method');
  const tracePath = document.getElementById('trace-path');
  const traceStatus = document.getElementById('trace-status');
  const traceReqId = document.getElementById('trace-reqid');
  const traceJson = document.getElementById('trace-json');
  const traceHistory = document.getElementById('trace-history');
  const traceHistoryList = document.getElementById('trace-history-list');
  const copyTraceBtn = document.getElementById('btn-copy-trace');
  const clearTraceBtn = document.getElementById('btn-clear-trace');

  let currentExp = null;

  function updateTtlAndCsrf() {
    const csrfVal = readCookie('csrf_token');
    csrfPill.textContent = csrfVal ? 'csrf_token: synced' : 'csrf_token: absent';
    csrfPill.className = `pill mono-val ${csrfVal ? 'pill-info' : 'pill-neutral'}`;

    if (!currentExp) {
      ttlPill.textContent = 'TTL: --';
      ttlPill.className = 'pill mono-val pill-neutral';
      return;
    }
    const text = formatTtl(currentExp);
    ttlPill.textContent = text === 'Expired' ? 'Token Expired' : `TTL: ${text}`;
    ttlPill.className = `pill mono-val ${text === 'Expired' ? 'pill-warn' : 'pill-ok'}`;
  }

  function render() {
    const authed = Boolean(state.accessToken);
    const decoded = decodeJwtParts(state.accessToken);
    currentExp = decoded?.payload?.exp || null;

    copyJwtBtn.disabled = !authed;
    clearJwtBtn.disabled = !authed;
    logoutBtn.disabled = !authed;

    document.querySelectorAll('[data-requires-auth="true"]').forEach((el) => {
      el.disabled = !authed;
    });

    if (authed && decoded) {
      authPill.textContent = 'Authenticated';
      authPill.className = 'pill pill-ok';
      claimsContainer.replaceChildren(buildClaimsTable(decoded));
    } else if (state.mfaToken) {
      authPill.textContent = 'MFA Challenge Pending';
      authPill.className = 'pill pill-warn';
      const note = document.createElement('p');
      note.className = 'empty-note';
      note.textContent = 'Password verified. Submit your TOTP code to exchange the MFA token for a session.';
      claimsContainer.replaceChildren(note);
    } else {
      authPill.textContent = 'Signed Out';
      authPill.className = 'pill pill-neutral';
      const note = document.createElement('p');
      note.className = 'empty-note';
      note.textContent = 'Authenticate on the left to decode live JWT claims in memory.';
      claimsContainer.replaceChildren(note);
    }

    updateTtlAndCsrf();

    const active = state.traces[state.activeTraceIndex];
    copyTraceBtn.disabled = !active;
    clearTraceBtn.disabled = state.traces.length === 0;

    if (!active) {
      traceMeta.hidden = true;
      traceHistory.hidden = true;
      traceJson.textContent = 'No API requests executed yet. Click a health pill or submit an auth flow.';
      return;
    }

    traceMeta.hidden = false;
    traceMethod.textContent = active.method;
    tracePath.textContent = active.path;
    traceStatus.textContent = active.status ? `${active.status} · ${active.durationMs}ms` : 'Network Error';
    traceStatus.className = `pill ${active.ok ? 'pill-ok' : 'pill-err'}`;
    traceReqId.textContent = active.requestId ? `X-Request-Id: ${active.requestId}` : '';
    traceJson.textContent = JSON.stringify(active.body, null, 2);

    if (state.traces.length > 1) {
      traceHistory.hidden = false;
      const buttons = state.traces.map((item, idx) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'chip-btn';
        btn.textContent = `${item.method} ${item.path.replace('/api/auth', '')} (${item.status || 'ERR'})`;
        btn.setAttribute('aria-pressed', String(idx === state.activeTraceIndex));
        btn.addEventListener('click', () => selectTrace(idx));
        return btn;
      });
      traceHistoryList.replaceChildren(...buttons);
    } else {
      traceHistory.hidden = true;
    }
  }

  copyJwtBtn.addEventListener('click', async () => {
    if (!state.accessToken) return;
    await navigator.clipboard.writeText(state.accessToken);
    onFeedback('info', 'Copied active JWT access token to clipboard.');
  });

  clearJwtBtn.addEventListener('click', () => {
    clearAuthSession();
    onFeedback('info', 'Cleared in-memory JWT token from the browser.');
  });

  copyTraceBtn.addEventListener('click', async () => {
    const active = state.traces[state.activeTraceIndex];
    if (!active) return;
    await navigator.clipboard.writeText(JSON.stringify(active.body, null, 2));
    onFeedback('info', 'Copied latest JSON trace payload.');
  });

  clearTraceBtn.addEventListener('click', () => {
    clearTraces();
  });

  setInterval(updateTtlAndCsrf, 1000);
  subscribe(render);
  render();
}
