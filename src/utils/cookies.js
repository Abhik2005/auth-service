'use strict';

const { config } = require('../config');
const { randomToken } = require('../utils/crypto');

const COOKIE_NAME = 'refresh_token';
const CSRF_COOKIE = 'csrf_token';
const CSRF_HEADER = 'x-csrf-token';

function cookieOptions() {
  return {
    httpOnly: true,
    secure: config.isProduction,
    sameSite: config.isProduction ? 'strict' : 'lax',
    path: '/api/auth',
    domain: config.cookieDomain || undefined,
    maxAge: config.jwt.refreshTtlMs,
  };
}

function csrfCookieOptions() {
  return {
    httpOnly: false,
    secure: config.isProduction,
    sameSite: config.isProduction ? 'strict' : 'lax',
    path: '/',
    domain: config.cookieDomain || undefined,
    maxAge: config.jwt.refreshTtlMs,
  };
}

function setRefreshCookie(res, token) {
  res.cookie(COOKIE_NAME, token, cookieOptions());
}

/**
 * Sets a CSRF token using a cookie/header double-submit pair. The token is
 * random per response; the client mirrors it in the X-CSRF-Token header.
 */
function setCsrfCookie(res) {
  const token = randomToken(24);
  res.cookie(CSRF_COOKIE, token, csrfCookieOptions());
  res.set(CSRF_HEADER, token);
  return token;
}

function clearRefreshCookie(res) {
  const options = cookieOptions();
  delete options.maxAge;
  res.clearCookie(COOKIE_NAME, options);
}

function clearCsrfCookie(res) {
  const options = csrfCookieOptions();
  delete options.maxAge;
  res.clearCookie(CSRF_COOKIE, options);
}

/**
 * Reads the refresh token from the request body or cookie. The body takes
 * precedence only for explicit non-browser clients; cookie flows are always
 * CSRF-checked by the middleware before reaching this point.
 */
function readRefreshToken(req) {
  const body = req.body?.refreshToken;
  if (typeof body === 'string' && body) return body;
  const cookie = req.cookies?.[COOKIE_NAME];
  return typeof cookie === 'string' && cookie ? cookie : null;
}

module.exports = {
  COOKIE_NAME,
  CSRF_COOKIE,
  CSRF_HEADER,
  setRefreshCookie,
  setCsrfCookie,
  clearRefreshCookie,
  clearCsrfCookie,
  readRefreshToken,
};
