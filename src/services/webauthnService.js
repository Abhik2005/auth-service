'use strict';

const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const User = require('../models/User');
const { config } = require('../config');
const { getRedis } = require('../config/redis');
const { AppError } = require('../utils/AppError');
const { hmac, randomToken, timingSafeEqual } = require('../utils/crypto');
const { decodeCbor, coseToJwk } = require('../utils/cbor');
const { issueSession } = require('./sessionService');
const auditService = require('./auditService');

const CHALLENGE_TTL_MS = 5 * 60 * 1000;
const LOGIN_TYP = 'webauthn_login';
const usedChallenges = new Map();

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

function pruneUsedChallenges() {
  const now = Date.now();
  for (const [k, exp] of usedChallenges) {
    if (exp <= now) usedChallenges.delete(k);
  }
}

async function claimLoginChallenge(jti) {
  const redis = getRedis();
  if (redis) {
    try {
      const ok = await redis.set(`wa:jti:${jti}`, '1', 'PX', CHALLENGE_TTL_MS, 'NX');
      return ok === 'OK';
    } catch {
      /* fall through to memory */
    }
  }
  pruneUsedChallenges();
  if (usedChallenges.has(jti)) return false;
  usedChallenges.set(jti, Date.now() + CHALLENGE_TTL_MS);
  return true;
}

function parseAuthData(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 37) {
    throw AppError.badRequest('Malformed authenticatorData', 'webauthn_invalid_auth_data');
  }
  const rpIdHash = buf.subarray(0, 32);
  const flags = buf[32];
  const signCount = buf.readUInt32BE(33);
  const attested = Boolean(flags & 0x40);

  if (!attested) {
    return { raw: buf, rpIdHash, flags, signCount, attested: false };
  }
  if (buf.length < 55) {
    throw AppError.badRequest('Truncated attested credential data', 'webauthn_invalid_auth_data');
  }
  const credIdLen = buf.readUInt16BE(53);
  const endCred = 55 + credIdLen;
  if (endCred >= buf.length) {
    throw AppError.badRequest('Truncated credential ID or public key', 'webauthn_invalid_auth_data');
  }
  const credentialId = buf.subarray(55, endCred).toString('base64url');
  const coseKey = decodeCbor(buf.subarray(endCred));

  return { raw: buf, rpIdHash, flags, signCount, attested: true, credentialId, coseKey };
}

function verifyClientData(clientDataJSONB64, { expectedType, expectedChallenge }) {
  let raw;
  let parsed;
  try {
    raw = Buffer.from(String(clientDataJSONB64), 'base64url');
    parsed = JSON.parse(raw.toString('utf8'));
  } catch {
    throw AppError.badRequest('Malformed clientDataJSON', 'webauthn_invalid_client_data');
  }

  if (parsed.type !== expectedType) {
    throw AppError.badRequest('Unexpected WebAuthn ceremony type', 'webauthn_invalid_client_data');
  }
  if (!parsed.challenge || !timingSafeEqual(parsed.challenge, expectedChallenge)) {
    throw AppError.unauthorized('WebAuthn challenge mismatch', 'webauthn_challenge_mismatch');
  }
  const origin = String(parsed.origin || '').replace(/\/$/, '');
  if (!config.webauthn.origins.includes(origin)) {
    throw AppError.forbidden('WebAuthn origin is not allowed', 'webauthn_origin_rejected');
  }
  return raw;
}

function verifyRpAndPresence(authData, { requireAttested = false } = {}) {
  const expectedRpHash = sha256(Buffer.from(config.webauthn.rpId, 'utf8'));
  if (!crypto.timingSafeEqual(authData.rpIdHash, expectedRpHash)) {
    throw AppError.forbidden('WebAuthn RP ID mismatch', 'webauthn_rp_mismatch');
  }
  if ((authData.flags & 0x01) === 0) {
    throw AppError.badRequest('User presence flag was not set', 'webauthn_user_not_present');
  }
  if (requireAttested && (!authData.attested || !authData.credentialId || !authData.coseKey)) {
    throw AppError.badRequest('Missing attested credential data', 'webauthn_invalid_auth_data');
  }
}

async function startRegistration(user) {
  const challenge = randomToken(32);
  await User.updateOne(
    { _id: user._id },
    {
      $set: {
        webauthnChallengeHash: hmac(challenge),
        webauthnChallengeExpiresAt: new Date(Date.now() + CHALLENGE_TTL_MS),
      },
    },
  );

  const excludeCredentials = (user.webauthnCredentials || []).map((c) => ({
    type: 'public-key',
    id: c.credentialId,
    ...(c.transports?.length ? { transports: c.transports } : {}),
  }));

  return {
    rp: { id: config.webauthn.rpId, name: config.webauthn.rpName },
    user: {
      id: Buffer.from(String(user._id), 'utf8').toString('base64url'),
      name: user.email,
      displayName: user.email,
    },
    challenge,
    pubKeyCredParams: [
      { type: 'public-key', alg: -7 },
      { type: 'public-key', alg: -257 },
      { type: 'public-key', alg: -8 },
    ],
    timeout: 60000,
    attestation: 'none',
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
    excludeCredentials,
  };
}

async function finishRegistration(user, { response, name = 'Passkey', transports = [] }, req) {
  const full = await User.findById(user._id).select('+webauthnChallengeHash +webauthnChallengeExpiresAt');
  if (!full?.webauthnChallengeHash || !full.webauthnChallengeExpiresAt) {
    throw AppError.badRequest('No passkey registration challenge in progress', 'webauthn_challenge_missing');
  }
  if (full.webauthnChallengeExpiresAt.getTime() <= Date.now()) {
    throw AppError.badRequest('Passkey registration challenge expired', 'webauthn_challenge_expired');
  }

  let clientData;
  try {
    clientData = JSON.parse(Buffer.from(String(response.clientDataJSON), 'base64url').toString('utf8'));
  } catch {
    throw AppError.badRequest('Malformed clientDataJSON', 'webauthn_invalid_client_data');
  }

  const claimed = await User.findOneAndUpdate(
    {
      _id: full._id,
      webauthnChallengeHash: hmac(String(clientData.challenge || '')),
      webauthnChallengeExpiresAt: { $gt: new Date() },
    },
    { $unset: { webauthnChallengeHash: '', webauthnChallengeExpiresAt: '' } },
    { new: false },
  );
  if (!claimed) {
    throw AppError.unauthorized('Passkey challenge invalid or already used', 'webauthn_challenge_mismatch');
  }

  verifyClientData(response.clientDataJSON, {
    expectedType: 'webauthn.create',
    expectedChallenge: clientData.challenge,
  });

  let attestation;
  try {
    attestation = decodeCbor(Buffer.from(String(response.attestationObject), 'base64url'));
  } catch {
    throw AppError.badRequest('Malformed attestationObject', 'webauthn_invalid_attestation');
  }

  const authData = parseAuthData(attestation?.authData);
  verifyRpAndPresence(authData, { requireAttested: true });

  const { alg, jwk } = coseToJwk(authData.coseKey);

  const duplicate = await User.exists({ 'webauthnCredentials.credentialId': authData.credentialId });
  if (duplicate) {
    throw AppError.conflict('Passkey credential is already registered', 'webauthn_credential_exists');
  }

  const credential = {
    credentialId: authData.credentialId,
    publicKeyJwk: jwk,
    alg,
    counter: authData.signCount,
    transports: Array.isArray(transports) ? transports.slice(0, 8) : [],
    name: String(name || 'Passkey').slice(0, 64),
    createdAt: new Date(),
    lastUsedAt: null,
  };

  await User.updateOne({ _id: full._id }, { $push: { webauthnCredentials: credential } });
  await auditService.record({
    userId: full._id,
    event: 'passkey_registered',
    req,
    metadata: { name: credential.name },
  });

  return {
    id: credential.credentialId,
    name: credential.name,
    createdAt: credential.createdAt,
    lastUsedAt: null,
  };
}

async function startAuthentication({ email } = {}) {
  const challenge = randomToken(32);
  const jti = randomToken(16);
  let allowCredentials = [];
  let userId = null;

  if (email) {
    const user = await User.findOne({ email: String(email).toLowerCase().trim() });
    if (user && !user.disabled && Array.isArray(user.webauthnCredentials)) {
      userId = String(user._id);
      allowCredentials = user.webauthnCredentials.map((c) => ({
        type: 'public-key',
        id: c.credentialId,
        ...(c.transports?.length ? { transports: c.transports } : {}),
      }));
    }
  }

  const challengeToken = jwt.sign(
    { typ: LOGIN_TYP, ch: challenge, jti, ...(userId ? { uid: userId } : {}) },
    config.jwt.secret,
    {
      expiresIn: '5m',
      issuer: config.jwt.issuer,
      audience: config.jwt.audience,
      algorithm: 'HS256',
    },
  );

  return {
    challengeToken,
    publicKey: {
      challenge,
      rpId: config.webauthn.rpId,
      timeout: 60000,
      userVerification: 'preferred',
      allowCredentials,
    },
  };
}

async function finishAuthentication({ challengeToken, id, response }, req) {
  let payload;
  try {
    payload = jwt.verify(challengeToken, config.jwt.secret, {
      issuer: config.jwt.issuer,
      audience: config.jwt.audience,
      algorithms: ['HS256'],
    });
  } catch {
    throw AppError.unauthorized('Passkey challenge token invalid or expired', 'webauthn_challenge_expired');
  }

  if (payload.typ !== LOGIN_TYP || !payload.ch || !payload.jti) {
    throw AppError.unauthorized('Passkey challenge token invalid', 'webauthn_challenge_mismatch');
  }

  const claimed = await claimLoginChallenge(payload.jti);
  if (!claimed) {
    throw AppError.unauthorized('Passkey challenge already consumed', 'webauthn_challenge_mismatch');
  }

  const clientDataRaw = verifyClientData(response.clientDataJSON, {
    expectedType: 'webauthn.get',
    expectedChallenge: payload.ch,
  });

  const authDataBuf = Buffer.from(String(response.authenticatorData), 'base64url');
  const authData = parseAuthData(authDataBuf);
  verifyRpAndPresence(authData, { requireAttested: false });

  const credId = String(id || '');
  const user = await User.findOne({ 'webauthnCredentials.credentialId': credId });
  if (!user) {
    throw AppError.unauthorized('Passkey not recognized', 'webauthn_invalid_credential');
  }
  if (payload.uid && String(user._id) !== String(payload.uid)) {
    throw AppError.unauthorized('Passkey does not match requested account', 'webauthn_invalid_credential');
  }
  if (user.disabled) {
    throw AppError.forbidden('Account has been disabled', 'account_disabled');
  }

  const cred = (user.webauthnCredentials || []).find((c) => c.credentialId === credId);
  if (!cred) {
    throw AppError.unauthorized('Passkey not recognized', 'webauthn_invalid_credential');
  }

  const signedData = Buffer.concat([authDataBuf, sha256(clientDataRaw)]);
  const signatureBuf = Buffer.from(String(response.signature), 'base64url');
  const keyObj = crypto.createPublicKey({ key: cred.publicKeyJwk, format: 'jwk' });
  const digestAlg = cred.alg === -8 ? null : 'sha256';
  const validSig = crypto.verify(digestAlg, signedData, keyObj, signatureBuf);

  if (!validSig) {
    await auditService.record({ userId: user._id, event: 'passkey_login_failed', req });
    throw AppError.unauthorized('Invalid passkey signature', 'webauthn_invalid_signature');
  }

  if (cred.counter > 0 && authData.signCount <= cred.counter) {
    await auditService.record({
      userId: user._id,
      event: 'passkey_clone_suspected',
      req,
      metadata: { credentialId: credId },
    });
    throw AppError.unauthorized('Passkey counter check failed', 'webauthn_counter_invalid');
  }

  await User.updateOne(
    { _id: user._id, 'webauthnCredentials.credentialId': credId },
    {
      $set: {
        lastLoginAt: new Date(),
        'webauthnCredentials.$.counter': authData.signCount,
        'webauthnCredentials.$.lastUsedAt': new Date(),
      },
    },
  );

  const tokens = await issueSession(user, req, { tokenVersion: user.tokenVersion });
  await auditService.record({ userId: user._id, event: 'passkey_login_success', req });
  return { user: user.toJSON(), ...tokens };
}

function listCredentials(user) {
  return (user.webauthnCredentials || []).map((c) => ({
    id: c.credentialId,
    name: c.name,
    createdAt: c.createdAt,
    lastUsedAt: c.lastUsedAt || null,
  }));
}

async function removeCredential(user, credentialId, req) {
  const res = await User.updateOne(
    { _id: user._id, 'webauthnCredentials.credentialId': credentialId },
    { $pull: { webauthnCredentials: { credentialId } } },
  );
  if (!res.modifiedCount) {
    throw AppError.notFound('Passkey not found', 'webauthn_credential_not_found');
  }
  await auditService.record({
    userId: user._id,
    event: 'passkey_removed',
    req,
    metadata: { credentialId },
  });
}

module.exports = {
  startRegistration,
  finishRegistration,
  startAuthentication,
  finishAuthentication,
  listCredentials,
  removeCredential,
};
