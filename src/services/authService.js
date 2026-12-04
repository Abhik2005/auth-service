'use strict';

const User = require('../models/User');
const Session = require('../models/Session');
const { config, requiresEmailVerification } = require('../config');
const { AppError } = require('../utils/AppError');
const { hashPassword, verifyPassword, burnTiming } = require('../utils/password');
const { randomToken, hmac, timingSafeEqual, encryptSecret, decryptSecret } = require('../utils/crypto');
const {
  generateSecret,
  verifyTotp,
  verifyTotpStep,
  otpauthUrl,
  generateBackupCodes,
} = require('../utils/totp');
const { signMfaToken, verifyMfaToken } = require('../utils/token');
const {
  issueSession,
  rotateSession,
  revokeSessionByToken,
  revokeAllForUser,
  revokeAllForUserExcept,
  findSessionByToken,
  isExpired,
  isWithinGrace,
} = require('./sessionService');
const { sendVerificationEmail, sendPasswordResetEmail, sendEmailChangeEmail } = require('./mailer');
const breachCheck = require('./breachCheck');
const loginThrottle = require('./loginThrottle');
const auditService = require('./auditService');

const EMAIL_IN_USE = 'Unable to register with the provided email address';

async function assertPasswordAcceptable(password) {
  const breached = await breachCheck.isBreached(password);
  if (breached) {
    throw AppError.badRequest(
      'This password has appeared in a known data breach. Choose a different password.',
      'password_breached',
    );
  }
}

function verificationFields() {
  if (!requiresEmailVerification()) return {};
  const token = randomToken(32);
  return {
    rawToken: token,
    fields: {
      emailVerified: false,
      emailVerificationTokenHash: hmac(token),
      emailVerificationExpiresAt: new Date(Date.now() + config.security.emailVerificationTtlMs),
    },
  };
}

function findBackupCodeIndex(hashes, normalized) {
  const target = hmac(normalized);
  let match = -1;
  for (let i = 0; i < hashes.length; i += 1) {
    if (timingSafeEqual(hashes[i], target) && match === -1) match = i;
  }
  return match;
}

function throttleKeyContext(email) {
  return { email: String(email || '').toLowerCase() };
}

/**
 * Guards endpoints that re-verify the current password or TOTP code while the
 * caller already holds a valid session (change-password, MFA enrollment, MFA
 * disable). Without this a stolen access token would allow unlimited guessing:
 * those routes are authenticated, so the login throttle never sees them.
 *
 * The counter is keyed by user id and kept in its own namespace, so guessing
 * here neither consumes the victim's login budget nor is reset by a successful
 * sign-in elsewhere.
 *
 * Returns whether this request claimed an attempt slot. The slot is reserved
 * before the (expensive) credential check, which bounds concurrent verification
 * work to `reauthMaxAttempts` and makes the limit atomic under parallel load.
 */
async function claimReauthAttempt(userId) {
  return loginThrottle.reserveAttempt(loginThrottle.REAUTH_SCOPE, String(userId), {
    maxAttempts: config.security.reauthMaxAttempts,
    lockMs: config.security.loginLockMs,
  });
}

async function assertReauthClaim(userId) {
  const { allowed } = await claimReauthAttempt(userId);
  if (!allowed) {
    await burnTiming('');
    throw AppError.tooMany('Too many failed verification attempts, please try again later', 'reauth_locked');
  }
}

async function clearReauthFailures(userId) {
  await loginThrottle.clearFailures(loginThrottle.REAUTH_SCOPE, String(userId));
}

async function register({ email, password }, req) {
  const existing = await User.exists({ email });
  if (existing) {
    await assertPasswordAcceptable(password);
    await hashPassword(password);
    throw AppError.conflict(EMAIL_IN_USE, 'email_unavailable');
  }

  await assertPasswordAcceptable(password);

  const passwordHash = await hashPassword(password);
  const verification = verificationFields();
  const verificationRequired = requiresEmailVerification();

  let user;
  try {
    user = await User.create({
      email,
      passwordHash,
      emailVerified: !verificationRequired,
      ...(verification.fields || {}),
    });
  } catch (error) {
    if (error.code === 11000) throw AppError.conflict(EMAIL_IN_USE, 'email_unavailable');
    throw error;
  }

  if (verification.rawToken) {
    sendVerificationEmail(email, verification.rawToken).catch(() => {});
  }

  await auditService.record({ userId: user._id, event: 'register', req });

  if (verificationRequired) {
    return {
      user: user.toJSON(),
      verificationRequired: true,
    };
  }

  const tokens = await issueSession(user, req, { tokenVersion: user.tokenVersion });
  return { user: user.toJSON(), ...tokens, verificationRequired: false };
}

async function login({ email, password }, req) {
  const ctx = throttleKeyContext(email);

  // Claim an attempt slot *before* touching the credential. The reservation is
  // atomic, so a burst of parallel requests cannot each read a stale counter
  // and exceed the limit, and concurrent password verification is bounded to
  // the configured number of attempts.
  const { allowed } = await loginThrottle.reserveAttempt(loginThrottle.LOGIN_SCOPE, ctx.email);
  if (!allowed) {
    await burnTiming(password);
    await auditService.record({ event: 'login_locked', req });
    throw AppError.tooMany('Too many failed sign-in attempts, please try again later', 'account_locked');
  }

  const user = await User.findOne({ email }).select('+passwordHash');

  if (!user || !user.passwordHash) {
    await burnTiming(password);
    throw AppError.unauthorized('Invalid email or password', 'invalid_credentials');
  }

  const valid = await verifyPassword(user.passwordHash, password);
  if (!valid) {
    await auditService.record({ userId: user._id, event: 'login_failed', req });
    throw AppError.unauthorized('Invalid email or password', 'invalid_credentials');
  }

  // The password was correct, so the password budget is reset. The MFA budget
  // lives in its own scope and is therefore unaffected, which is what stops a
  // correct password from resetting the MFA brute-force counter.
  await loginThrottle.clearFailures(loginThrottle.LOGIN_SCOPE, ctx.email);

  if (user.disabled) {
    throw AppError.forbidden('Account has been disabled', 'account_disabled');
  }

  if (requiresEmailVerification() && !user.emailVerified) {
    throw AppError.forbidden('Email address has not been verified', 'email_not_verified');
  }

  if (user.mfa?.enabled) {
    const jti = randomToken(24);
    await User.updateOne(
      { _id: user._id },
      {
        $set: {
          mfaChallengeHash: hmac(jti),
          mfaChallengeExpiresAt: new Date(Date.now() + config.jwt.mfaTtlMs),
        },
      },
    );
    return {
      mfaRequired: true,
      mfaToken: signMfaToken(user._id, jti),
    };
  }

  await User.updateOne({ _id: user._id }, { $set: { lastLoginAt: new Date() } });

  const tokens = await issueSession(user, req, { tokenVersion: user.tokenVersion });
  await auditService.record({ userId: user._id, event: 'login_success', req });
  return { user: user.toJSON(), ...tokens };
}

function normalizeBackupCode(code) {
  return String(code).replace(/[\s-]/g, '').toUpperCase();
}

async function completeMfaLogin({ mfaToken, code }, req) {
  let payload;
  try {
    payload = verifyMfaToken(mfaToken);
  } catch {
    throw AppError.unauthorized('MFA challenge is invalid or expired', 'invalid_mfa_token');
  }

  const user = await User.findById(payload.sub).select(
    '+mfa.secret +mfa.backupCodeHashes +mfaChallengeHash +mfaChallengeExpiresAt +mfaLastUsedStep',
  );
  if (!user || !user.mfa?.enabled) {
    throw AppError.unauthorized('MFA challenge is invalid or expired', 'invalid_mfa_token');
  }
  if (user.disabled) {
    throw AppError.forbidden('Account has been disabled', 'account_disabled');
  }

  if (
    !user.mfaChallengeHash ||
    !payload.jti ||
    !timingSafeEqual(user.mfaChallengeHash, hmac(payload.jti)) ||
    !user.mfaChallengeExpiresAt ||
    user.mfaChallengeExpiresAt.getTime() <= Date.now()
  ) {
    throw AppError.unauthorized('MFA challenge is invalid or expired', 'invalid_mfa_token');
  }

  const ctx = throttleKeyContext(user.email);

  // Separate budget from the password step so completing MFA does not fight
  // with the login counter, while still being atomic under concurrency.
  const { allowed } = await loginThrottle.reserveAttempt(loginThrottle.MFA_SCOPE, ctx.email);
  if (!allowed) {
    throw AppError.tooMany('Too many failed sign-in attempts, please try again later', 'account_locked');
  }

  const provided = String(code || '').trim();
  const mfaSecret = decryptSecret(user.mfa.secret);
  let ok = false;

  // A TOTP code is only valid once. The matched time-step is claimed
  // atomically so a code observed on the wire cannot be replayed inside the
  // acceptance window.
  const step = verifyTotpStep(mfaSecret, provided);
  if (step !== null) {
    const claimed = await User.findOneAndUpdate(
      {
        _id: user._id,
        $or: [{ mfaLastUsedStep: null }, { mfaLastUsedStep: { $lt: step } }],
      },
      { $set: { mfaLastUsedStep: step } },
      { new: false },
    );
    ok = Boolean(claimed);
  }

  if (!ok) {
    const normalized = normalizeBackupCode(provided);
    const hashes = user.mfa.backupCodeHashes || [];
    const index = findBackupCodeIndex(hashes, normalized);
    if (index !== -1) {
      // Consume the matched code atomically so two concurrent requests cannot
      // both spend the same single-use backup code.
      const consumed = await User.findOneAndUpdate(
        { _id: user._id, 'mfa.backupCodeHashes': hashes[index] },
        { $pull: { 'mfa.backupCodeHashes': hashes[index] } },
        { new: false },
      );
      ok = Boolean(consumed);
    }
  }

  if (!ok) {
    await auditService.record({ userId: user._id, event: 'mfa_login_failed', req });
    throw AppError.unauthorized('Invalid authentication code', 'invalid_mfa_code');
  }

  await loginThrottle.clearFailures(loginThrottle.MFA_SCOPE, ctx.email);
  await User.updateOne(
    { _id: user._id },
    {
      $set: { lastLoginAt: new Date() },
      $unset: { mfaChallengeHash: '', mfaChallengeExpiresAt: '' },
    },
  );
  const tokens = await issueSession(user, req, { tokenVersion: user.tokenVersion });
  await auditService.record({ userId: user._id, event: 'mfa_login_success', req });
  return { user: user.toJSON(), ...tokens };
}

async function refresh(refreshToken, req) {
  const current = await findSessionByToken(refreshToken);
  if (!current) {
    throw AppError.unauthorized('Invalid or expired refresh token', 'invalid_refresh_token');
  }

  const user = await User.findById(current.user);
  if (!user) throw AppError.unauthorized('Invalid refresh token', 'invalid_refresh_token');
  if (user.disabled) throw AppError.forbidden('Account has been disabled', 'account_disabled');

  const withinPotentialGrace =
    current.revokedAt && current.revokedReason === 'rotated' && isWithinGrace(current);

  if (!isExpired(current) && (!current.revokedAt || withinPotentialGrace)) {
    if (requiresEmailVerification() && !user.emailVerified) {
      throw AppError.unauthorized('Invalid refresh token', 'invalid_refresh_token');
    }
    if (Number(user.tokenVersion || 0) !== Number(current.tokenVersion || 0)) {
      throw AppError.unauthorized('Invalid refresh token', 'invalid_refresh_token');
    }
  }

  const result = await rotateSession(refreshToken, req, { prefetchedSession: current });
  if (result.status !== 'ok') {
    if (result.status === 'reuse') {
      await auditService.record({
        userId: result.userId || current.user,
        event: 'refresh_reuse_detected',
        req,
        metadata: { family: result.family || current.family },
      });
    }
    throw AppError.unauthorized('Invalid or expired refresh token', 'invalid_refresh_token');
  }

  return {
    accessToken: result.accessToken,
    refreshToken: result.refreshToken,
    user: user.toJSON(),
  };
}

async function logout({ refreshToken, allDevices }, req = null) {
  const session = refreshToken ? await findSessionByToken(refreshToken) : null;
  if (allDevices && session) {
    const count = await revokeAllForUser(session.user, 'logout_all');
    await auditService.record({ userId: session.user, event: 'logout_all', req, metadata: { count } });
    return count;
  }
  if (refreshToken) {
    const revoked = await revokeSessionByToken(refreshToken);
    if (revoked && session) {
      await auditService.record({ userId: session.user, event: 'logout', req });
    }
  }
  return 0;
}

async function verifyEmail(token, req = null) {
  const hash = hmac(token);
  const user = await User.findOne({
    emailVerificationTokenHash: hash,
    emailVerificationExpiresAt: { $gt: new Date() },
  }).select('+emailVerificationTokenHash +emailVerificationExpiresAt');

  if (!user) {
    throw AppError.badRequest('Verification link is invalid or has expired', 'invalid_verification_token');
  }

  user.emailVerified = true;
  user.emailVerificationTokenHash = undefined;
  user.emailVerificationExpiresAt = undefined;
  await user.save();

  await auditService.record({ userId: user._id, event: 'email_verified', req });
  return { email: user.email };
}

async function resendVerification({ email }) {
  const user = await User.findOne({ email }).select('+emailVerificationTokenHash');
  if (!user || user.emailVerified) return;

  const token = randomToken(32);
  user.emailVerificationTokenHash = hmac(token);
  user.emailVerificationExpiresAt = new Date(Date.now() + config.security.emailVerificationTtlMs);
  await user.save();

  sendVerificationEmail(email, token).catch(() => {});
}

async function forgotPassword({ email }, req = null) {
  const user = await User.findOne({ email });
  if (!user) return;

  const token = randomToken(32);
  user.passwordResetTokenHash = hmac(token);
  user.passwordResetExpiresAt = new Date(Date.now() + config.security.passwordResetTtlMs);
  await user.save();

  sendPasswordResetEmail(email, token).catch(() => {});
  await auditService.record({ userId: user._id, event: 'password_reset_requested', req });
}

async function resetPassword({ token, password }, req = null) {
  const hash = hmac(token);
  const user = await User.findOne({
    passwordResetTokenHash: hash,
    passwordResetExpiresAt: { $gt: new Date() },
  }).select('+passwordResetTokenHash +passwordResetExpiresAt');

  if (!user) throw AppError.badRequest('Reset link is invalid or has expired', 'invalid_reset_token');

  await assertPasswordAcceptable(password);

  user.passwordHash = await hashPassword(password);
  user.passwordResetTokenHash = undefined;
  user.passwordResetExpiresAt = undefined;
  user.passwordChangedAt = new Date();
  user.tokenVersion = (user.tokenVersion || 0) + 1;
  await user.save();

  await revokeAllForUser(user._id, 'password_reset');
  await auditService.record({ userId: user._id, event: 'password_reset_completed', req });
}

async function changePassword(user, { currentPassword, newPassword }, req = null) {
  const full = await User.findById(user._id).select('+passwordHash');
  if (!full) throw AppError.unauthorized('User no longer exists', 'invalid_token');
  if (!full.passwordHash) {
    throw AppError.badRequest('Account does not have a password set', 'password_not_set');
  }

  await assertReauthClaim(full._id);

  const valid = await verifyPassword(full.passwordHash, currentPassword);
  if (!valid) {
    throw AppError.badRequest('Current password is incorrect', 'invalid_password');
  }

  await clearReauthFailures(full._id);

  await assertPasswordAcceptable(newPassword);

  full.passwordHash = await hashPassword(newPassword);
  full.passwordChangedAt = new Date();
  full.tokenVersion = (full.tokenVersion || 0) + 1;
  await full.save();

  const revoked = await revokeAllForUser(full._id, 'password_change');
  await auditService.record({ userId: full._id, event: 'password_changed', req });
  return revoked;
}

async function startMfaEnrollment(user, { password } = {}) {
  const full = await User.findById(user._id).select('+passwordHash +mfa.pendingSecret +mfa.secret');
  if (!full) throw AppError.unauthorized('User no longer exists', 'invalid_token');
  if (!full.passwordHash) {
    throw AppError.badRequest('Account does not have a password set', 'password_not_set');
  }
  if (full.mfa?.enabled) throw AppError.conflict('MFA is already enabled', 'mfa_already_enabled');

  await assertReauthClaim(full._id);

  const valid = await verifyPassword(full.passwordHash, password);
  if (!valid) {
    throw AppError.badRequest('Password is incorrect', 'invalid_password');
  }

  await clearReauthFailures(full._id);

  const secret = generateSecret();
  full.mfa.pendingSecret = encryptSecret(secret);
  await full.save();

  return {
    secret,
    otpauthUrl: otpauthUrl({ secret, label: full.email, issuer: config.jwt.issuer }),
  };
}

async function confirmMfaEnrollment(user, { code }, req) {
  const full = await User.findById(user._id).select('+mfa.pendingSecret +mfa.secret +mfa.backupCodeHashes');
  if (!full?.mfa?.pendingSecret) {
    throw AppError.badRequest('No MFA enrollment in progress', 'mfa_enrollment_missing');
  }

  await assertReauthClaim(full._id);

  const pendingSecret = decryptSecret(full.mfa.pendingSecret);
  if (!verifyTotp(pendingSecret, code)) {
    throw AppError.badRequest('Invalid authentication code', 'invalid_mfa_code');
  }

  await clearReauthFailures(full._id);

  const backupCodes = generateBackupCodes();
  full.mfa.enabled = true;
  full.mfa.secret = encryptSecret(pendingSecret);
  full.mfa.pendingSecret = undefined;
  full.mfa.enrolledAt = new Date();
  full.mfa.backupCodeHashes = backupCodes.map((c) => hmac(normalizeBackupCode(c)));
  await full.save();

  const currentSessionId = req?.auth?.sessionId;
  if (currentSessionId) {
    await revokeAllForUserExcept(full._id, currentSessionId, 'mfa_change');
  } else {
    await revokeAllForUser(full._id, 'mfa_change');
  }

  await auditService.record({ userId: full._id, event: 'mfa_enabled', req });
  return { backupCodes };
}

async function disableMfa(user, { password, code }, req = null) {
  const full = await User.findById(user._id).select('+passwordHash +mfa.secret +mfa.backupCodeHashes');
  if (!full?.mfa?.enabled) throw AppError.badRequest('MFA is not enabled', 'mfa_not_enabled');
  if (!full.passwordHash) {
    throw AppError.badRequest('Account does not have a password set', 'password_not_set');
  }

  await assertReauthClaim(full._id);

  const validPassword = await verifyPassword(full.passwordHash, password);
  if (!validPassword) {
    throw AppError.badRequest('Password is incorrect', 'invalid_password');
  }

  const mfaSecret = decryptSecret(full.mfa.secret);
  if (!verifyTotp(mfaSecret, code)) {
    throw AppError.badRequest('Invalid authentication code', 'invalid_mfa_code');
  }

  await clearReauthFailures(full._id);

  full.mfa.enabled = false;
  full.mfa.secret = undefined;
  full.mfa.backupCodeHashes = [];
  full.mfa.enrolledAt = null;
  full.tokenVersion = (full.tokenVersion || 0) + 1;
  await full.save();

  await revokeAllForUser(full._id, 'mfa_change');
  await auditService.record({ userId: full._id, event: 'mfa_disabled', req });
}

async function deleteAccount(user, { password }, req = null) {
  const full = await User.findById(user._id).select('+passwordHash');
  if (!full) throw AppError.unauthorized('User no longer exists', 'invalid_token');
  if (!full.passwordHash) {
    throw AppError.badRequest('Account does not have a password set', 'password_not_set');
  }

  await assertReauthClaim(full._id);

  const valid = await verifyPassword(full.passwordHash, password);
  if (!valid) {
    throw AppError.badRequest('Password is incorrect', 'invalid_password');
  }

  await clearReauthFailures(full._id);
  await revokeAllForUser(full._id, 'account_deleted');
  await Session.deleteMany({ user: full._id });
  await User.deleteOne({ _id: full._id });
  await auditService.record({ userId: full._id, event: 'account_deleted', req });
}

async function requestEmailChange(user, { password, newEmail }, req = null) {
  const full = await User.findById(user._id).select('+passwordHash');
  if (!full) throw AppError.unauthorized('User no longer exists', 'invalid_token');
  if (!full.passwordHash) {
    throw AppError.badRequest('Account does not have a password set', 'password_not_set');
  }

  await assertReauthClaim(full._id);

  const valid = await verifyPassword(full.passwordHash, password);
  if (!valid) {
    throw AppError.badRequest('Password is incorrect', 'invalid_password');
  }

  await clearReauthFailures(full._id);

  if (newEmail === full.email) {
    throw AppError.badRequest('New email must differ from the current email', 'same_email');
  }

  const inUse = await User.exists({ email: newEmail });
  if (inUse) {
    throw AppError.conflict(EMAIL_IN_USE, 'email_unavailable');
  }

  const rawToken = randomToken(32);
  full.pendingEmail = newEmail;
  full.pendingEmailTokenHash = hmac(rawToken);
  full.pendingEmailExpiresAt = new Date(Date.now() + config.security.emailVerificationTtlMs);
  await full.save();

  sendEmailChangeEmail(newEmail, rawToken).catch(() => {});
  await auditService.record({ userId: full._id, event: 'email_change_requested', req });
}

async function confirmEmailChange(token, req = null) {
  const hash = hmac(token);
  const user = await User.findOne({
    pendingEmailTokenHash: hash,
    pendingEmailExpiresAt: { $gt: new Date() },
  }).select('+pendingEmail +pendingEmailTokenHash +pendingEmailExpiresAt');

  if (!user || !user.pendingEmail) {
    throw AppError.badRequest('Email change link is invalid or has expired', 'invalid_email_change_token');
  }

  const nextEmail = user.pendingEmail;
  const conflict = await User.exists({ email: nextEmail, _id: { $ne: user._id } });
  if (conflict) {
    throw AppError.conflict(EMAIL_IN_USE, 'email_unavailable');
  }

  user.email = nextEmail;
  user.emailVerified = true;
  user.pendingEmail = undefined;
  user.pendingEmailTokenHash = undefined;
  user.pendingEmailExpiresAt = undefined;
  user.tokenVersion = (user.tokenVersion || 0) + 1;

  try {
    await user.save();
  } catch (error) {
    if (error.code === 11000) throw AppError.conflict(EMAIL_IN_USE, 'email_unavailable');
    throw error;
  }

  await revokeAllForUser(user._id, 'email_change');
  await auditService.record({ userId: user._id, event: 'email_changed', req });
  return { email: user.email };
}

module.exports = {
  register,
  login,
  completeMfaLogin,
  refresh,
  logout,
  verifyEmail,
  resendVerification,
  forgotPassword,
  resetPassword,
  changePassword,
  startMfaEnrollment,
  confirmMfaEnrollment,
  disableMfa,
  deleteAccount,
  requestEmailChange,
  confirmEmailChange,
  normalizeBackupCode,
};
