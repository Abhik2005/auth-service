'use strict';

const { config } = require('../config');
const { getRedis } = require('../config/redis');
const logger = require('../config/logger');
const metrics = require('../config/metrics');

const memory = new Map();
const MAX_ENTRIES = 50000;
let lastFallbackWarnAt = 0;

function recordRedisFallback(op, error) {
  metrics.inc('redis_fallback_total', { component: 'session_cache', op });
  const t = Date.now();
  if (t - lastFallbackWarnAt >= 30000) {
    lastFallbackWarnAt = t;
    logger.warn('Redis session cache unavailable; falling back to process memory', {
      op,
      error: error?.message,
    });
  }
}

function now() {
  return Date.now();
}

function prune() {
  if (memory.size < MAX_ENTRIES) {
    const t = now();
    for (const [k, entry] of memory) {
      if (entry.expiresAt <= t) memory.delete(k);
    }
    return;
  }
  for (const [k, entry] of memory) {
    if (entry.expiresAt <= now()) memory.delete(k);
  }
  while (memory.size > MAX_ENTRIES) {
    const oldest = memory.keys().next().value;
    if (oldest === undefined) break;
    memory.delete(oldest);
  }
}

function cacheKey(sessionId) {
  return `sess:${sessionId}`;
}

function encode(userId, tokenVersion) {
  return `${userId}:${Number(tokenVersion || 0)}`;
}

/**
 * Returns true only when the cached entry matches the caller's user id and
 * token version. Entries are keyed by session id alone so a revocation is a
 * single exact delete, which keeps cache invalidation reliable.
 */
async function getActive(userId, sessionId, tokenVersion) {
  if (!config.security.sessionCacheTtlMs) return null;
  const expected = encode(userId, tokenVersion);

  const redis = getRedis();
  if (redis) {
    try {
      const value = await redis.get(cacheKey(sessionId));
      if (!value) return null;
      return value === expected ? true : null;
    } catch (error) {
      recordRedisFallback('get', error);
    }
  }

  prune();
  const entry = memory.get(cacheKey(sessionId));
  if (!entry) return null;
  if (entry.expiresAt <= now()) {
    memory.delete(cacheKey(sessionId));
    return null;
  }
  return entry.value === expected ? true : null;
}

async function setActive(userId, sessionId, tokenVersion, absoluteExpiresAt) {
  if (!config.security.sessionCacheTtlMs) return;
  let ttlMs = config.security.sessionCacheTtlMs;

  if (absoluteExpiresAt) {
    const remaining = new Date(absoluteExpiresAt).getTime() - now();
    if (remaining <= 0) return;
    ttlMs = Math.min(ttlMs, remaining);
  }

  const value = encode(userId, tokenVersion);
  const redis = getRedis();
  if (redis) {
    try {
      await redis.set(cacheKey(sessionId), value, 'PX', Math.max(1, Math.ceil(ttlMs)));
      return;
    } catch (error) {
      recordRedisFallback('set', error);
    }
  }
  prune();
  memory.set(cacheKey(sessionId), { value, expiresAt: now() + ttlMs });
}

async function clearSession(_userId, sessionId) {
  memory.delete(cacheKey(sessionId));
  const redis = getRedis();
  if (redis) {
    try {
      await redis.del(cacheKey(sessionId));
    } catch (error) {
      recordRedisFallback('clear', error);
    }
  }
}

function clearAll() {
  memory.clear();
}

module.exports = { getActive, setActive, clearSession, clearAll };
