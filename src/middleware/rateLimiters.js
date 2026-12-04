'use strict';

const rateLimit = require('express-rate-limit');
const { RedisStore } = require('rate-limit-redis');
const { config } = require('../config');
const { getRedis } = require('../config/redis');
const { AppError } = require('../utils/AppError');

const { ipKeyGenerator } = rateLimit;

function buildStore(prefix) {
  const redis = getRedis();
  if (!redis) return undefined;
  return new RedisStore({
    prefix: `rl:${prefix}:`,
    sendCommand: (...args) => redis.call(...args),
  });
}

/**
 * Keys by the normalized client address. express-rate-limit's helper collapses
 * IPv6 addresses to their /56 subnet so a single client cannot rotate through
 * addresses within its allocation to multiply the budget.
 */
function clientKey(req) {
  return ipKeyGenerator(req.ip || req.socket?.remoteAddress || 'unknown');
}

function limiter({ windowMs, limit, prefix, skipSuccessfulRequests = false }) {
  if (!config.rateLimit.enabled) {
    return (_req, _res, next) => next();
  }
  return rateLimit({
    windowMs,
    limit,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    skipSuccessfulRequests,
    keyGenerator: clientKey,
    store: buildStore(prefix),
    handler: (_req, _res, next) => {
      next(AppError.tooMany('Too many requests, please try again later', 'rate_limited'));
    },
  });
}

const apiLimiter = limiter({ windowMs: 60 * 1000, limit: 120, prefix: 'api' });
const authLimiter = limiter({ windowMs: 15 * 60 * 1000, limit: 30, prefix: 'auth' });
const loginLimiter = limiter({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  prefix: 'login',
  skipSuccessfulRequests: true,
});
const passwordResetLimiter = limiter({ windowMs: 60 * 60 * 1000, limit: 5, prefix: 'reset' });

module.exports = { apiLimiter, authLimiter, loginLimiter, passwordResetLimiter };
