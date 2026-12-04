'use strict';

const authService = require('../services/authService');
const adminService = require('../services/adminService');
const auditService = require('../services/auditService');
const oauthService = require('../services/oauthService');
const webauthnService = require('../services/webauthnService');
const { config } = require('../config');
const { listSessions, revokeSessionById } = require('../services/sessionService');
const { asyncHandler } = require('../middleware/asyncHandler');
const { AppError } = require('../utils/AppError');
const {
  setRefreshCookie,
  setCsrfCookie,
  clearRefreshCookie,
  clearCsrfCookie,
  readRefreshToken,
} = require('../utils/cookies');

function noStore(res) {
  res.set('Cache-Control', 'no-store');
  res.set('Pragma', 'no-cache');
}

function respondWithTokens(res, status, payload) {
  noStore(res);
  if (payload.refreshToken) {
    setRefreshCookie(res, payload.refreshToken);
    setCsrfCookie(res);
  }
  return res.status(status).json({
    data: {
      user: payload.user,
      accessToken: payload.accessToken,
      ...(payload.verificationRequired !== undefined
        ? { verificationRequired: payload.verificationRequired }
        : {}),
    },
  });
}

const register = asyncHandler(async (req, res) => {
  const result = await authService.register(req.body, req);
  return respondWithTokens(res, 201, result);
});

const login = asyncHandler(async (req, res) => {
  const result = await authService.login(req.body, req);
  if (result.mfaRequired) {
    noStore(res);
    return res.status(200).json({ data: { mfaRequired: true, mfaToken: result.mfaToken } });
  }
  return respondWithTokens(res, 200, result);
});

const mfaLogin = asyncHandler(async (req, res) => {
  const result = await authService.completeMfaLogin(req.body, req);
  return respondWithTokens(res, 200, result);
});

const refresh = asyncHandler(async (req, res) => {
  const token = readRefreshToken(req);
  if (!token) throw AppError.unauthorized('Refresh token is required', 'missing_refresh_token');

  try {
    const result = await authService.refresh(token, req);
    return respondWithTokens(res, 200, result);
  } catch (error) {
    clearRefreshCookie(res);
    clearCsrfCookie(res);
    throw error;
  }
});

const logout = asyncHandler(async (req, res) => {
  const token = readRefreshToken(req);
  const allDevices = Boolean(req.body?.allDevices);
  await authService.logout({ refreshToken: token, allDevices }, req);
  clearRefreshCookie(res);
  clearCsrfCookie(res);
  noStore(res);
  return res.status(204).send();
});

const me = asyncHandler(async (req, res) => {
  noStore(res);
  return res.json({ data: { user: req.user.toJSON() } });
});

const verifyEmail = asyncHandler(async (req, res) => {
  const result = await authService.verifyEmail(req.body.token, req);
  noStore(res);
  return res.json({ data: result });
});

const resendVerification = asyncHandler(async (req, res) => {
  await authService.resendVerification(req.body);
  return res.status(202).json({
    data: { message: 'If that account needs verification, a new link has been sent.' },
  });
});

const forgotPassword = asyncHandler(async (req, res) => {
  await authService.forgotPassword(req.body, req);
  return res.status(202).json({
    data: { message: 'If that email exists, a password reset link has been sent.' },
  });
});

const resetPassword = asyncHandler(async (req, res) => {
  await authService.resetPassword(req.body, req);
  clearRefreshCookie(res);
  clearCsrfCookie(res);
  noStore(res);
  return res.json({ data: { message: 'Password has been reset. Please sign in again.' } });
});

const changePassword = asyncHandler(async (req, res) => {
  const revoked = await authService.changePassword(req.user, req.body, req);
  clearRefreshCookie(res);
  clearCsrfCookie(res);
  noStore(res);
  return res.json({
    data: { message: 'Password updated. All sessions have been signed out.', revokedSessions: revoked },
  });
});

const sessions = asyncHandler(async (req, res) => {
  const items = await listSessions(req.user._id);
  noStore(res);
  return res.json({
    data: {
      sessions: items.map((s) => ({
        id: s._id,
        userAgent: s.userAgent,
        ip: s.ip,
        createdAt: s.createdAt,
        expiresAt: s.expiresAt,
        current: String(s._id) === String(req.auth?.sessionId),
      })),
    },
  });
});

const revokeSession = asyncHandler(async (req, res) => {
  const revoked = await revokeSessionById(req.params.id, req.user._id);
  if (!revoked) throw AppError.notFound('Session not found', 'session_not_found');
  return res.status(204).send();
});

const startMfa = asyncHandler(async (req, res) => {
  const result = await authService.startMfaEnrollment(req.user, req.body);
  noStore(res);
  return res.json({ data: result });
});

const confirmMfa = asyncHandler(async (req, res) => {
  const result = await authService.confirmMfaEnrollment(req.user, req.body, req);
  noStore(res);
  return res.json({ data: result });
});

const disableMfa = asyncHandler(async (req, res) => {
  await authService.disableMfa(req.user, req.body, req);
  clearRefreshCookie(res);
  clearCsrfCookie(res);
  noStore(res);
  return res.json({ data: { message: 'MFA disabled. All sessions have been signed out.' } });
});

const deleteMe = asyncHandler(async (req, res) => {
  await authService.deleteAccount(req.user, req.body, req);
  clearRefreshCookie(res);
  clearCsrfCookie(res);
  noStore(res);
  return res.status(204).send();
});

const changeEmail = asyncHandler(async (req, res) => {
  await authService.requestEmailChange(req.user, req.body, req);
  noStore(res);
  return res.status(202).json({
    data: { message: 'A confirmation link has been sent to the new email address.' },
  });
});

const confirmEmailChange = asyncHandler(async (req, res) => {
  const result = await authService.confirmEmailChange(req.body.token, req);
  clearRefreshCookie(res);
  clearCsrfCookie(res);
  noStore(res);
  return res.json({ data: result });
});

const auditLogs = asyncHandler(async (req, res) => {
  const result = await auditService.listLogs({ ...req.query, userId: req.user._id });
  noStore(res);
  return res.json({ data: result });
});

const adminListUsers = asyncHandler(async (req, res) => {
  const result = await adminService.listUsers(req.query);
  noStore(res);
  return res.json({ data: result });
});

const adminUpdateRole = asyncHandler(async (req, res) => {
  const user = await adminService.updateUserRole(req.user._id, req.params.id, req.body.role, req);
  noStore(res);
  return res.json({ data: { user } });
});

const adminUpdateStatus = asyncHandler(async (req, res) => {
  const user = await adminService.updateUserStatus(req.user._id, req.params.id, req.body, req);
  noStore(res);
  return res.json({ data: { user } });
});

const adminRevokeSessions = asyncHandler(async (req, res) => {
  const result = await adminService.revokeUserSessions(req.params.id, req.user._id, req);
  noStore(res);
  return res.json({ data: result });
});

const adminAuditLogs = asyncHandler(async (req, res) => {
  const result = await auditService.listLogs(req.query);
  noStore(res);
  return res.json({ data: result });
});

const oauthProviders = asyncHandler(async (_req, res) => {
  return res.json({ data: { providers: oauthService.listProviders() } });
});

const oauthStart = asyncHandler(async (req, res) => {
  const { authorizationUrl, state, stateCookieValue } = oauthService.startAuthorization(req.params.provider, {
    redirectUri: req.query.redirectUri,
  });
  res.cookie(oauthService.OAUTH_STATE_COOKIE, stateCookieValue, {
    httpOnly: true,
    secure: config.isProduction,
    sameSite: 'lax',
    path: '/api/auth/oauth',
    maxAge: 10 * 60 * 1000,
  });
  noStore(res);
  if (req.query.redirect) {
    return res.redirect(302, authorizationUrl);
  }
  return res.json({ data: { authorizationUrl, state } });
});

const oauthCallback = asyncHandler(async (req, res) => {
  try {
    const result = await oauthService.completeCallback(req.params.provider, req.body, req);
    res.clearCookie(oauthService.OAUTH_STATE_COOKIE, {
      httpOnly: true,
      secure: config.isProduction,
      sameSite: 'lax',
      path: '/api/auth/oauth',
    });
    return respondWithTokens(res, 200, result);
  } catch (error) {
    res.clearCookie(oauthService.OAUTH_STATE_COOKIE, {
      httpOnly: true,
      secure: config.isProduction,
      sameSite: 'lax',
      path: '/api/auth/oauth',
    });
    throw error;
  }
});

const webauthnRegisterOptions = asyncHandler(async (req, res) => {
  const options = await webauthnService.startRegistration(req.user);
  noStore(res);
  return res.json({ data: options });
});

const webauthnRegisterVerify = asyncHandler(async (req, res) => {
  const credential = await webauthnService.finishRegistration(req.user, req.body, req);
  noStore(res);
  return res.status(201).json({ data: { credential } });
});

const webauthnLoginOptions = asyncHandler(async (req, res) => {
  const result = await webauthnService.startAuthentication(req.body);
  noStore(res);
  return res.json({ data: result });
});

const webauthnLoginVerify = asyncHandler(async (req, res) => {
  const result = await webauthnService.finishAuthentication(req.body, req);
  return respondWithTokens(res, 200, result);
});

const webauthnCredentials = asyncHandler(async (req, res) => {
  noStore(res);
  return res.json({ data: { credentials: webauthnService.listCredentials(req.user) } });
});

const webauthnRemoveCredential = asyncHandler(async (req, res) => {
  await webauthnService.removeCredential(req.user, req.params.id, req);
  return res.status(204).send();
});

module.exports = {
  register,
  login,
  mfaLogin,
  refresh,
  logout,
  me,
  deleteMe,
  changeEmail,
  confirmEmailChange,
  auditLogs,
  verifyEmail,
  resendVerification,
  forgotPassword,
  resetPassword,
  changePassword,
  sessions,
  revokeSession,
  startMfa,
  confirmMfa,
  disableMfa,
  adminListUsers,
  adminUpdateRole,
  adminUpdateStatus,
  adminRevokeSessions,
  adminAuditLogs,
  oauthProviders,
  oauthStart,
  oauthCallback,
  webauthnRegisterOptions,
  webauthnRegisterVerify,
  webauthnLoginOptions,
  webauthnLoginVerify,
  webauthnCredentials,
  webauthnRemoveCredential,
};
