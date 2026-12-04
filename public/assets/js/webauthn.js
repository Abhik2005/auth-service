import { apiRequest } from './api.js';
import { setAuthSession } from './state.js';

function base64urlToUint8Array(base64url) {
  const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), '=');
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function bufferToBase64url(buf) {
  const bytes = new Uint8Array(buf);
  let str = '';
  for (const byte of bytes) {
    str += String.fromCharCode(byte);
  }
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function assertWebAuthnSupported() {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error('WebAuthn is not supported or unavailable in this browser context.');
  }
}

export async function registerPasskey(name) {
  assertWebAuthnSupported();
  const optionsRes = await apiRequest('POST', '/api/auth/webauthn/register/options', {
    auth: true,
    body: {},
  });
  const opts = optionsRes.data;

  const publicKey = {
    ...opts,
    challenge: base64urlToUint8Array(opts.challenge),
    user: {
      ...opts.user,
      id: base64urlToUint8Array(opts.user.id),
    },
    excludeCredentials: (opts.excludeCredentials || []).map((cred) => ({
      ...cred,
      id: base64urlToUint8Array(cred.id),
    })),
  };

  const credential = await navigator.credentials.create({ publicKey });
  if (!credential) throw new Error('Passkey creation was cancelled.');

  const payload = {
    id: credential.id,
    rawId: bufferToBase64url(credential.rawId),
    name: name || 'Passkey',
    transports:
      typeof credential.response.getTransports === 'function' ? credential.response.getTransports() : [],
    response: {
      clientDataJSON: bufferToBase64url(credential.response.clientDataJSON),
      attestationObject: bufferToBase64url(credential.response.attestationObject),
    },
  };

  return apiRequest('POST', '/api/auth/webauthn/register/verify', {
    auth: true,
    body: payload,
  });
}

export async function loginWithPasskey(email) {
  assertWebAuthnSupported();
  const optionsRes = await apiRequest('POST', '/api/auth/webauthn/login/options', {
    body: email ? { email } : {},
  });

  const { challengeToken, publicKey: serverPub } = optionsRes.data;
  const publicKey = {
    ...serverPub,
    challenge: base64urlToUint8Array(serverPub.challenge),
    allowCredentials: (serverPub.allowCredentials || []).map((cred) => ({
      ...cred,
      id: base64urlToUint8Array(cred.id),
    })),
  };

  const assertion = await navigator.credentials.get({ publicKey });
  if (!assertion) throw new Error('Passkey sign-in was cancelled.');

  const payload = {
    challengeToken,
    id: assertion.id,
    rawId: bufferToBase64url(assertion.rawId),
    response: {
      clientDataJSON: bufferToBase64url(assertion.response.clientDataJSON),
      authenticatorData: bufferToBase64url(assertion.response.authenticatorData),
      signature: bufferToBase64url(assertion.response.signature),
      ...(assertion.response.userHandle
        ? { userHandle: bufferToBase64url(assertion.response.userHandle) }
        : {}),
    },
  };

  const verifyRes = await apiRequest('POST', '/api/auth/webauthn/login/verify', {
    body: payload,
  });
  setAuthSession({
    accessToken: verifyRes.data?.accessToken,
    user: verifyRes.data?.user,
  });
  return verifyRes;
}
