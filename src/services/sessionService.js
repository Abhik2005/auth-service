'use strict';

const crypto = require('crypto');
const Session = require('../models/Session');
const { config } = require('../config');
const { hmac, randomToken } = require('../utils/crypto');
const { signAccessToken } = require('../utils/token');
const sessionCache = require('./sessionCache');

const EXPLICIT_REVOCATIONS = [
  'logout',
  'logout_all',
  'password_change',
  'password_reset',
  'mfa_change',
  'user',
  'session_limit',
  'absolute_expiry',
  'role_change',
  'admin_revoked',
  'account_deleted',
  'account_disabled',
  'email_change',
];

function expiryDate() {
  return new Date(Date.now() + config.jwt.refreshTtlMs);
}

function absoluteExpiryDate() {
  return new Date(Date.now() + config.security.sessionAbsoluteTtlMs);
}

function meta(req) {
  return {
    userAgent: String(req.get('user-agent') || '').slice(0, 300),
    ip: String(req.ip || '').slice(0, 64),
  };
}

function isWithinGrace(session, now = Date.now()) {
  if (!session.rotatedAt) return false;
  return now - new Date(session.rotatedAt).getTime() <= config.security.refreshGraceMs;
}

/**
 * Fails closed on a session past either its sliding expiry or its absolute
 * lifetime. A missing absolute expiry is treated as expired so a document that
 * predates the field can never live forever.
 */
function isExpired(session, now = Date.now()) {
  if (!session.absoluteExpiresAt) return true;
  if (new Date(session.absoluteExpiresAt).getTime() <= now) return true;
  if (session.expiresAt && new Date(session.expiresAt).getTime() <= now) return true;
  return false;
}

async function revokeDocuments(ids, userId, reason) {
  if (ids.length === 0) return 0;
  await Session.updateMany({ _id: { $in: ids } }, { $set: { revokedAt: new Date(), revokedReason: reason } });
  await Promise.all(ids.map((id) => sessionCache.clearSession(userId, id)));
  return ids.length;
}

/**
 * Revokes every session in a family, including predecessors that were already
 * rotated. Marking the whole family is what prevents a previously rotated
 * token from being replayed through the grace window after an explicit
 * revocation (logout, password change, reuse detection, and so on).
 */
async function revokeFamily(family, userId, reason = 'reuse') {
  const targets = await Session.find({ family, revokedReason: { $in: [null, 'rotated'] } })
    .select('_id')
    .lean();
  return revokeDocuments(
    targets.map((doc) => doc._id),
    userId,
    reason,
  );
}

async function enforceSessionLimit(userId, { excludeIds = [] } = {}) {
  const max = config.security.maxSessionsPerUser;
  const filter = { user: userId, revokedAt: null };
  if (excludeIds.length > 0) {
    filter._id = { $nin: excludeIds };
  }
  const excess = await Session.find(filter).sort({ createdAt: -1 }).skip(max).select('_id').lean();

  return revokeDocuments(
    excess.map((doc) => doc._id),
    userId,
    'session_limit',
  );
}

async function issueSession(
  user,
  req,
  { family, tokenVersion = 0, absoluteExpiresAt, excludeFromLimit = [] } = {},
) {
  const refreshToken = randomToken(48);
  const refreshTokenHash = hmac(refreshToken);

  const session = await Session.create({
    user: user._id,
    refreshTokenHash,
    family: family || crypto.randomUUID(),
    tokenVersion,
    absoluteExpiresAt: absoluteExpiresAt || absoluteExpiryDate(),
    expiresAt: expiryDate(),
    ...meta(req),
  });

  await enforceSessionLimit(user._id, { excludeIds: excludeFromLimit });
  await sessionCache.setActive(user._id, session._id, tokenVersion, session.absoluteExpiresAt);

  return {
    accessToken: signAccessToken({ userId: user._id, sessionId: session._id, tokenVersion }),
    refreshToken,
    session,
  };
}

async function familyExplicitlyRevoked(family) {
  const hit = await Session.exists({
    family,
    revokedReason: { $in: EXPLICIT_REVOCATIONS },
  });
  return Boolean(hit);
}

async function rotateSession(refreshToken, req, { prefetchedSession = null } = {}) {
  const current =
    prefetchedSession || (await Session.findOne({ refreshTokenHash: hmac(String(refreshToken)) }));

  if (!current) return { status: 'invalid' };

  if (isExpired(current)) {
    await revokeDocuments([current._id], current.user, 'expired');
    return { status: 'expired' };
  }

  if (current.revokedAt) {
    const withinGrace = current.revokedReason === 'rotated' && isWithinGrace(current);

    if (withinGrace && !(await familyExplicitlyRevoked(current.family))) {
      // Claim the single grace replay atomically. Only one caller may redeem a
      // rotated token inside the grace window, so a stolen rotated token cannot
      // mint unlimited sessions.
      const claimed = await Session.findOneAndUpdate(
        { _id: current._id, graceReplayUsedAt: null },
        { $set: { graceReplayUsedAt: new Date() } },
        { new: false },
      );
      if (claimed) {
        const next = await issueSession({ _id: current.user }, req, {
          family: current.family,
          tokenVersion: current.tokenVersion,
          absoluteExpiresAt: current.absoluteExpiresAt,
        });
        return { status: 'ok', replayed: true, ...next };
      }

      // The grace replay was already redeemed by a legitimate parallel caller
      // (another tab, a retried request). Reject this one, but do not revoke
      // the family: the sessions created by the concurrent rotations are valid,
      // and nuking them would punish a benign race or let a replayed token
      // become a denial-of-service against the honest client.
      return { status: 'grace_exhausted' };
    }

    await revokeFamily(current.family, current.user, 'reuse');
    return { status: 'reuse', userId: current.user, family: current.family };
  }

  const next = await issueSession({ _id: current.user }, req, {
    family: current.family,
    tokenVersion: current.tokenVersion,
    absoluteExpiresAt: current.absoluteExpiresAt,
    excludeFromLimit: [current._id],
  });

  const updated = await Session.findOneAndUpdate(
    { _id: current._id, revokedAt: null },
    {
      $set: {
        revokedAt: new Date(),
        revokedReason: 'rotated',
        rotatedAt: new Date(),
        replacedBy: next.session._id.toString(),
      },
    },
    { new: false },
  );

  if (!updated) {
    await revokeDocuments([next.session._id], current.user, 'reuse');
    return { status: 'reuse', userId: current.user, family: current.family };
  }

  await sessionCache.clearSession(current.user, current._id, current.tokenVersion);
  return { status: 'ok', ...next };
}

async function isSessionActive(sessionId, userId, tokenVersion) {
  const cached = await sessionCache.getActive(userId, sessionId, tokenVersion);
  if (cached === true) return true;

  const session = await Session.findById(sessionId)
    .select('user revokedAt expiresAt absoluteExpiresAt tokenVersion')
    .lean();
  if (!session) return false;
  if (String(session.user) !== String(userId)) return false;
  if (session.revokedAt) return false;
  if (isExpired(session)) return false;
  if (Number(tokenVersion || 0) !== Number(session.tokenVersion || 0)) return false;

  await sessionCache.setActive(userId, sessionId, tokenVersion, session.absoluteExpiresAt);
  return true;
}

async function findSessionByToken(refreshToken) {
  return Session.findOne({ refreshTokenHash: hmac(String(refreshToken)) })
    .select('user family revokedAt revokedReason rotatedAt expiresAt absoluteExpiresAt tokenVersion')
    .lean();
}

async function revokeSessionByToken(refreshToken) {
  const session = await findSessionByToken(refreshToken);
  if (!session) return false;
  await revokeFamily(session.family, session.user, 'logout');
  return true;
}

async function revokeSessionById(sessionId, userId) {
  const filter = { _id: sessionId, revokedAt: null };
  if (userId) filter.user = userId;
  const session = await Session.findOne(filter).select('family user').lean();
  if (!session) return false;
  await revokeFamily(session.family, session.user, 'user');
  return true;
}

async function revokeAllForUser(userId, reason = 'logout_all') {
  const targets = await Session.find({ user: userId, revokedAt: null }).select('_id').lean();
  const count = await revokeDocuments(
    targets.map((doc) => doc._id),
    userId,
    reason,
  );
  return count;
}

async function revokeAllForUserExcept(userId, keepSessionId, reason = 'revoked') {
  const targets = await Session.find({ user: userId, revokedAt: null }).select('_id').lean();
  const ids = targets.map((doc) => doc._id).filter((id) => String(id) !== String(keepSessionId));
  const count = await revokeDocuments(ids, userId, reason);
  return count;
}

async function listSessions(userId) {
  const now = new Date();
  return Session.find({
    user: userId,
    revokedAt: null,
    expiresAt: { $gt: now },
    absoluteExpiresAt: { $gt: now },
  })
    .sort({ createdAt: -1 })
    .select('_id userAgent ip createdAt expiresAt absoluteExpiresAt')
    .lean();
}

module.exports = {
  issueSession,
  rotateSession,
  isSessionActive,
  isExpired,
  isWithinGrace,
  revokeSessionByToken,
  revokeSessionById,
  revokeAllForUser,
  revokeAllForUserExcept,
  revokeFamily,
  listSessions,
  findSessionByToken,
  enforceSessionLimit,
};
