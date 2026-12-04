export const state = {
  accessToken: null,
  mfaToken: null,
  user: null,
  traces: [],
  activeTraceIndex: 0,
};

const listeners = new Set();

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function notify() {
  for (const fn of listeners) fn(state);
}

export function setAuthSession({ accessToken, user }) {
  state.accessToken = accessToken || null;
  if (user) state.user = user;
  state.mfaToken = null;
  notify();
}

export function setMfaChallenge(mfaToken) {
  state.mfaToken = mfaToken || null;
  notify();
}

export function clearAuthSession() {
  state.accessToken = null;
  state.mfaToken = null;
  state.user = null;
  notify();
}

export function pushTrace(entry) {
  state.traces = [entry, ...state.traces].slice(0, 6);
  state.activeTraceIndex = 0;
  notify();
}

export function selectTrace(index) {
  if (index >= 0 && index < state.traces.length) {
    state.activeTraceIndex = index;
    notify();
  }
}

export function clearTraces() {
  state.traces = [];
  state.activeTraceIndex = 0;
  notify();
}
