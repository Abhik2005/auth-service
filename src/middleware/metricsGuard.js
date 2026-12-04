'use strict';

const crypto = require('crypto');
const { config } = require('../config');
const { AppError } = require('../utils/AppError');

function isLoopback(address) {
  const value = String(address || '');
  return value === '127.0.0.1' || value === '::1' || value === '::ffff:127.0.0.1' || value.startsWith('127.');
}

function timingSafeMatches(expected, provided) {
  const a = Buffer.from(String(expected));
  const b = Buffer.from(String(provided));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Builds the Prometheus scrape guard. When a token is configured the caller
 * must present it as a bearer token. Otherwise the endpoint is restricted to
 * loopback callers so it is never exposed on a public listener.
 */
function createMetricsGuard({ token = config.observability.metricsToken } = {}) {
  return function metricsGuard(req, _res, next) {
    if (token) {
      const header = req.headers.authorization || '';
      if (!header.startsWith('Bearer ')) {
        return next(AppError.unauthorized('Metrics token required', 'metrics_unauthorized'));
      }
      if (!timingSafeMatches(token, header.slice(7).trim())) {
        return next(AppError.forbidden('Metrics token invalid', 'metrics_forbidden'));
      }
      return next();
    }

    if (isLoopback(req.socket?.remoteAddress) || isLoopback(req.ip)) return next();
    return next(AppError.forbidden('Metrics endpoint is not publicly accessible', 'metrics_forbidden'));
  };
}

const metricsGuard = createMetricsGuard();

module.exports = { metricsGuard, createMetricsGuard, isLoopback };
