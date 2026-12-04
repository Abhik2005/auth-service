'use strict';

const { AppError } = require('../utils/AppError');

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const COOKIE_FLOW_PATHS = new Set(['/refresh', '/logout']);

/**
 * Double-submit CSRF protection for the cookie refresh and logout flows.
 *
 * The check is skipped when the request targets a non-cookie endpoint (so a
 * stale refresh cookie does not block sign-in or Bearer-authenticated calls)
 * or when the request carries no refresh cookie at all, i.e. a non-browser
 * client sending the token purely in the body. Merely including a body
 * `refreshToken` is never sufficient to skip the check, because a cross-site
 * form can post form-encoded fields.
 */
function csrfProtection(req, _res, next) {
  if (SAFE_METHODS.has(req.method)) return next();
  if (req.path && !COOKIE_FLOW_PATHS.has(req.path)) return next();
  if (!req.cookies?.refresh_token) return next();

  const cookieToken = req.cookies?.csrf_token;
  const headerToken = req.get('x-csrf-token');

  if (!cookieToken || !headerToken || cookieToken !== headerToken) {
    return next(AppError.forbidden('CSRF token missing or invalid', 'csrf_failed'));
  }

  return next();
}

module.exports = { csrfProtection };
