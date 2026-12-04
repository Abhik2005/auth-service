'use strict';

const { AppError } = require('../utils/AppError');
const { verifyAccessToken } = require('../utils/token');
const { isSessionActive } = require('../services/sessionService');
const { requiresEmailVerification } = require('../config');
const User = require('../models/User');
const { asyncHandler } = require('./asyncHandler');

const authenticate = asyncHandler(async (req, _res, next) => {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    throw AppError.unauthorized('Missing bearer token', 'missing_token');
  }

  const token = header.slice(7).trim();
  let payload;
  try {
    payload = verifyAccessToken(token);
  } catch {
    throw AppError.unauthorized('Invalid or expired token', 'invalid_token');
  }

  const active = await isSessionActive(payload.sid, payload.sub, payload.tv);
  if (!active) {
    throw AppError.unauthorized('Session is no longer active', 'session_revoked');
  }

  const user = await User.findById(payload.sub);
  if (!user) {
    throw AppError.unauthorized('User no longer exists', 'invalid_token');
  }

  if (Number(payload.tv || 0) !== Number(user.tokenVersion || 0)) {
    throw AppError.unauthorized('Session is no longer active', 'session_revoked');
  }

  if (user.disabled) {
    throw AppError.forbidden('Account has been disabled', 'account_disabled');
  }

  if (requiresEmailVerification() && !user.emailVerified) {
    throw AppError.forbidden('Email address has not been verified', 'email_not_verified');
  }

  req.user = user;
  req.auth = { sessionId: payload.sid, jti: payload.jti, tokenVersion: payload.tv };
  next();
});

const requireRole =
  (...roles) =>
  (req, _res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return next(AppError.forbidden('Insufficient permissions', 'forbidden'));
    }
    return next();
  };

module.exports = { authenticate, requireRole };
