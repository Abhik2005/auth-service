'use strict';

const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const { config } = require('../config');

const ACCESS_TYPE = 'access';
const MFA_TYPE = 'mfa';
const TTL_UNIT_SEC = { s: 1, m: 60, h: 3600, d: 86400 };

function parseTtlSeconds(ttl) {
  const match = /^(\d+)([smhd])$/.exec(String(ttl));
  if (!match) throw new Error(`Invalid JWT TTL: ${ttl}`);
  return Number(match[1]) * TTL_UNIT_SEC[match[2]];
}

function b64urlJson(obj) {
  return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

function signEdDsa(payload, privateKey, { subject, expiresIn, issuer, audience, keyid }) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'EdDSA', typ: 'JWT', ...(keyid ? { kid: keyid } : {}) };
  const claims = {
    ...payload,
    iat: now,
    exp: now + parseTtlSeconds(expiresIn),
    iss: issuer,
    aud: audience,
    sub: subject,
  };
  const signingInput = `${b64urlJson(header)}.${b64urlJson(claims)}`;
  const sig = crypto.sign(null, Buffer.from(signingInput), privateKey).toString('base64url');
  return `${signingInput}.${sig}`;
}

function verifyEdDsa(token, publicKey, { issuer, audience }) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw new Error('Malformed JWT');
  const [headerB64, payloadB64, sigB64] = parts;
  const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
  if (header.alg !== 'EdDSA') throw new Error('Unexpected JWT algorithm');

  const ok = crypto.verify(
    null,
    Buffer.from(`${headerB64}.${payloadB64}`),
    publicKey,
    Buffer.from(sigB64, 'base64url'),
  );
  if (!ok) throw new Error('Invalid JWT signature');

  const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || now >= payload.exp) throw new Error('JWT expired');
  if (issuer && payload.iss !== issuer) throw new Error('Invalid JWT issuer');
  if (audience && payload.aud !== audience) throw new Error('Invalid JWT audience');
  return payload;
}

function signWithConfig(payload, options) {
  if (config.jwt.algorithm === 'EdDSA') {
    return signEdDsa(payload, config.jwt.privateKey, options);
  }
  return jwt.sign(payload, signingKey(), { ...options, algorithm: config.jwt.algorithm });
}

function verifyWithConfig(token) {
  const { key, algorithms } = verifyingMaterial(token);
  if (algorithms[0] === 'EdDSA') {
    return verifyEdDsa(token, key, { issuer: config.jwt.issuer, audience: config.jwt.audience });
  }
  return jwt.verify(token, key, {
    issuer: config.jwt.issuer,
    audience: config.jwt.audience,
    algorithms,
  });
}

function signingKey() {
  return config.jwt.algorithm === 'HS256' ? config.jwt.secret : config.jwt.privateKey;
}

function verifyingMaterial(token) {
  const additional = config.jwt.additionalPublicKeys || [];
  if (additional.length > 0) {
    const decoded = jwt.decode(token, { complete: true });
    const kid = decoded?.header?.kid;
    if (kid) {
      const match = additional.find((k) => k.kid === kid);
      if (match) {
        return { key: match.publicKey, algorithms: [match.alg] };
      }
    }
  }
  return {
    key: config.jwt.algorithm === 'HS256' ? config.jwt.secret : config.jwt.publicKey,
    algorithms: [config.jwt.algorithm],
  };
}

function signAccessToken({ userId, sessionId, tokenVersion = 0 }) {
  const options = {
    subject: String(userId),
    expiresIn: config.jwt.accessTtl,
    issuer: config.jwt.issuer,
    audience: config.jwt.audience,
  };
  if (config.jwt.algorithm !== 'HS256' && config.jwt.keyId) {
    options.keyid = config.jwt.keyId;
  }
  return signWithConfig(
    {
      typ: ACCESS_TYPE,
      sid: sessionId,
      jti: crypto.randomUUID(),
      tv: tokenVersion,
    },
    options,
  );
}

function verifyAccessToken(token) {
  const payload = verifyWithConfig(token);

  if (payload.typ !== ACCESS_TYPE || !payload.sub || !payload.sid) {
    const error = new Error('Malformed access token');
    error.code = 'invalid_token';
    throw error;
  }

  return payload;
}

function signMfaToken(userId, jti = crypto.randomUUID()) {
  const options = {
    subject: String(userId),
    expiresIn: config.jwt.mfaTtl,
    issuer: config.jwt.issuer,
    audience: config.jwt.audience,
  };
  if (config.jwt.algorithm !== 'HS256' && config.jwt.keyId) {
    options.keyid = config.jwt.keyId;
  }
  return signWithConfig({ typ: MFA_TYPE, jti }, options);
}

function verifyMfaToken(token) {
  const payload = verifyWithConfig(token);

  if (payload.typ !== MFA_TYPE || !payload.sub) {
    const error = new Error('Malformed mfa token');
    error.code = 'invalid_token';
    throw error;
  }

  return payload;
}

function exportJwk(publicKey, alg, kid) {
  const jwk = crypto.createPublicKey(publicKey).export({ format: 'jwk' });
  return {
    ...jwk,
    use: 'sig',
    alg,
    kid,
  };
}

function getJwks() {
  const keys = [];
  if (config.jwt.algorithm !== 'HS256' && config.jwt.publicKey) {
    keys.push(exportJwk(config.jwt.publicKey, config.jwt.algorithm, config.jwt.keyId || 'default'));
  }
  for (const extra of config.jwt.additionalPublicKeys || []) {
    keys.push(exportJwk(extra.publicKey, extra.alg, extra.kid));
  }
  return { keys };
}

module.exports = {
  signAccessToken,
  verifyAccessToken,
  signMfaToken,
  verifyMfaToken,
  getJwks,
  ACCESS_TYPE,
  MFA_TYPE,
};
