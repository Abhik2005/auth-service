'use strict';

const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const User = require('../models/User');
const { config } = require('../config');
const { AppError } = require('../utils/AppError');
const { hmac, randomToken, timingSafeEqual } = require('../utils/crypto');
const { issueSession } = require('./sessionService');
const auditService = require('./auditService');

const STATE_TYPE = 'oauth_state';
const OAUTH_STATE_COOKIE = 'oauth_state';
const HTTP_TIMEOUT_MS = 5000;
const JWKS_CACHE_TTL_MS = 10 * 60 * 1000;

const jwksCache = new Map();

function getProvider(providerId) {
  const id = String(providerId || '').toLowerCase();
  const provider = config.oauth.providers[id];
  if (!provider) {
    throw AppError.notFound(`OAuth provider "${id}" is not configured`, 'oauth_provider_not_found');
  }
  return provider;
}

function listProviders() {
  return Object.keys(config.oauth.providers);
}

function defaultRedirectUri(provider) {
  return provider.redirectUri || `${config.appUrl}/oauth/${provider.id}/callback`;
}

function pkceChallenge(verifier) {
  return crypto.createHash('sha256').update(verifier).digest('base64url');
}

function startAuthorization(providerId, { redirectUri } = {}) {
  const provider = getProvider(providerId);
  const stateId = randomToken(24);
  const codeVerifier = randomToken(48);
  const nonce = randomToken(24);
  const resolvedRedirect = redirectUri || defaultRedirectUri(provider);

  const stateToken = jwt.sign(
    {
      typ: STATE_TYPE,
      sid: stateId,
      prv: provider.id,
      cv: codeVerifier,
      nonce,
      ru: resolvedRedirect,
    },
    config.jwt.secret,
    {
      expiresIn: '10m',
      issuer: config.jwt.issuer,
      audience: config.jwt.audience,
      algorithm: 'HS256',
    },
  );

  const params = new URLSearchParams({
    response_type: 'code',
    client_id: provider.clientId,
    redirect_uri: resolvedRedirect,
    scope: provider.scopes.join(' '),
    state: stateToken,
    code_challenge: pkceChallenge(codeVerifier),
    code_challenge_method: 'S256',
    nonce,
  });

  const sep = provider.authorizeUrl.includes('?') ? '&' : '?';
  return {
    authorizationUrl: `${provider.authorizeUrl}${sep}${params.toString()}`,
    state: stateToken,
    stateCookieValue: hmac(stateId),
  };
}

async function fetchJson(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), HTTP_TIMEOUT_MS);
  try {
    const res = await fetch(url, { ...options, signal: controller.signal });
    const data = await res.json().catch(() => null);
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    return data;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchProviderKey(jwksUri, kid) {
  const cached = jwksCache.get(jwksUri);
  let keys = cached && cached.expiresAt > Date.now() ? cached.keys : null;
  if (!keys) {
    const data = await fetchJson(jwksUri);
    keys = Array.isArray(data?.keys) ? data.keys : [];
    jwksCache.set(jwksUri, { keys, expiresAt: Date.now() + JWKS_CACHE_TTL_MS });
  }
  const jwk = kid ? keys.find((k) => k.kid === kid) : keys[0];
  if (!jwk) throw new Error('Matching JWKS key not found');
  return { jwk, keyObj: crypto.createPublicKey({ key: jwk, format: 'jwk' }) };
}

async function verifyIdToken(idToken, provider, expectedNonce) {
  const decoded = jwt.decode(idToken, { complete: true });
  const kid = decoded?.header?.kid;
  const alg = decoded?.header?.alg;
  const { keyObj } = await fetchProviderKey(provider.jwksUri, kid);

  let claims;
  if (alg === 'EdDSA') {
    const parts = String(idToken).split('.');
    if (parts.length !== 3) throw new Error('Malformed id_token');
    const ok = crypto.verify(
      null,
      Buffer.from(`${parts[0]}.${parts[1]}`),
      keyObj,
      Buffer.from(parts[2], 'base64url'),
    );
    if (!ok) throw new Error('Invalid id_token signature');
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    const now = Math.floor(Date.now() / 1000);
    if (typeof claims.exp !== 'number' || now >= claims.exp) throw new Error('Expired id_token');
    if (provider.issuer && claims.iss !== provider.issuer) throw new Error('Invalid id_token issuer');
    const audOk = Array.isArray(claims.aud)
      ? claims.aud.includes(provider.clientId)
      : claims.aud === provider.clientId;
    if (!audOk) throw new Error('Invalid id_token audience');
  } else {
    claims = jwt.verify(idToken, keyObj, {
      audience: provider.clientId,
      ...(provider.issuer ? { issuer: provider.issuer } : {}),
      algorithms: ['RS256', 'ES256'],
    });
  }

  if (expectedNonce && claims.nonce !== expectedNonce) {
    throw new Error('OIDC nonce mismatch');
  }

  return {
    sub: String(claims.sub || ''),
    email: String(claims.email || '')
      .toLowerCase()
      .trim(),
    emailVerified: Boolean(claims.email_verified),
  };
}

async function resolveIdentity(provider, tokenData, expectedNonce) {
  if (tokenData.id_token && provider.jwksUri) {
    return verifyIdToken(tokenData.id_token, provider, expectedNonce);
  }
  if (!provider.userinfoUrl || !tokenData.access_token) {
    throw new Error('No userinfo endpoint or id_token verifier available');
  }
  const info = await fetchJson(provider.userinfoUrl, {
    headers: { Authorization: `Bearer ${tokenData.access_token}` },
  });
  return {
    sub: String(info?.sub || info?.id || ''),
    email: String(info?.email || '')
      .toLowerCase()
      .trim(),
    emailVerified: Boolean(info?.email_verified ?? info?.verified_email),
  };
}

async function completeCallback(providerId, { code, state }, req) {
  const provider = getProvider(providerId);

  let statePayload;
  try {
    statePayload = jwt.verify(state, config.jwt.secret, {
      issuer: config.jwt.issuer,
      audience: config.jwt.audience,
      algorithms: ['HS256'],
    });
  } catch {
    throw AppError.unauthorized('OAuth state is invalid or expired', 'invalid_oauth_state');
  }

  if (statePayload.typ !== STATE_TYPE || statePayload.prv !== provider.id || !statePayload.sid) {
    throw AppError.unauthorized('OAuth state is invalid or expired', 'invalid_oauth_state');
  }

  const stateCookie = req.cookies?.[OAUTH_STATE_COOKIE];
  if (!stateCookie || !timingSafeEqual(stateCookie, hmac(statePayload.sid))) {
    throw AppError.forbidden('OAuth state cookie missing or mismatched', 'invalid_oauth_state');
  }

  let tokenData;
  try {
    tokenData = await fetchJson(provider.tokenUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: statePayload.ru,
        client_id: provider.clientId,
        client_secret: provider.clientSecret,
        code_verifier: statePayload.cv,
      }).toString(),
    });
  } catch {
    throw AppError.unauthorized('Failed to exchange OAuth authorization code', 'oauth_exchange_failed');
  }

  let identity;
  try {
    identity = await resolveIdentity(provider, tokenData, statePayload.nonce);
  } catch {
    throw AppError.unauthorized('Failed to verify OAuth identity', 'oauth_identity_invalid');
  }

  if (!identity.sub || !identity.email || !identity.emailVerified) {
    throw AppError.forbidden('OAuth account must have a verified email address', 'oauth_email_unverified');
  }

  let user = await User.findOne({
    'oauthAccounts.provider': provider.id,
    'oauthAccounts.providerId': identity.sub,
  });

  if (!user) {
    user = await User.findOne({ email: identity.email });
    if (user) {
      if (user.disabled) {
        throw AppError.forbidden('Account has been disabled', 'account_disabled');
      }
      user.oauthAccounts.push({ provider: provider.id, providerId: identity.sub, linkedAt: new Date() });
      if (!user.emailVerified) user.emailVerified = true;
    } else {
      user = new User({
        email: identity.email,
        emailVerified: true,
        oauthAccounts: [{ provider: provider.id, providerId: identity.sub, linkedAt: new Date() }],
      });
    }
  } else if (user.disabled) {
    throw AppError.forbidden('Account has been disabled', 'account_disabled');
  }

  user.lastLoginAt = new Date();
  await user.save();

  const tokens = await issueSession(user, req, { tokenVersion: user.tokenVersion });
  await auditService.record({
    userId: user._id,
    event: 'oauth_login_success',
    req,
    metadata: { provider: provider.id },
  });

  return { user: user.toJSON(), ...tokens };
}

function clearJwksCache() {
  jwksCache.clear();
}

module.exports = {
  OAUTH_STATE_COOKIE,
  listProviders,
  startAuthorization,
  completeCallback,
  clearJwksCache,
};
