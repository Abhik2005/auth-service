import { pushTrace, state } from './state.js';

export function readCookie(name) {
  const prefix = `${encodeURIComponent(name)}=`;
  const parts = document.cookie ? document.cookie.split('; ') : [];
  for (const part of parts) {
    if (part.startsWith(prefix)) {
      return decodeURIComponent(part.slice(prefix.length));
    }
  }
  return '';
}

export class ApiClientError extends Error {
  constructor(message, { status, code, details, payload } = {}) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
    this.details = details;
    this.payload = payload;
  }
}

export async function apiRequest(method, path, { body, auth = false, csrf = false } = {}) {
  const headers = {};
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (auth && state.accessToken) {
    headers.Authorization = `Bearer ${state.accessToken}`;
  }
  if (csrf) {
    const csrfToken = readCookie('csrf_token');
    if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
  }

  const startedAt = performance.now();
  let response;
  let data = null;

  try {
    response = await fetch(path, {
      method,
      headers,
      credentials: 'same-origin',
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
  } catch (networkErr) {
    const durationMs = Math.round(performance.now() - startedAt);
    pushTrace({
      method,
      path,
      status: 0,
      ok: false,
      durationMs,
      requestId: '',
      body: { error: networkErr.message || 'Network request failed' },
    });
    throw new ApiClientError(networkErr.message || 'Network request failed', { status: 0 });
  }

  const durationMs = Math.round(performance.now() - startedAt);
  const requestId = response.headers.get('X-Request-Id') || '';
  const contentType = response.headers.get('Content-Type') || '';

  if (response.status !== 204) {
    if (contentType.includes('application/json')) {
      data = await response.json().catch(() => null);
    } else {
      const rawText = await response.text().catch(() => '');
      data = rawText ? { raw: rawText } : null;
    }
  }

  pushTrace({
    method,
    path,
    status: response.status,
    ok: response.ok,
    durationMs,
    requestId,
    body: data ?? (response.ok ? { status: `${response.status} No Content` } : null),
  });

  if (!response.ok) {
    const errObj = data?.error || {};
    const msg = errObj.message || `Request failed with status ${response.status}`;
    throw new ApiClientError(msg, {
      status: response.status,
      code: errObj.code,
      details: errObj.details,
      payload: data,
    });
  }

  return data;
}
