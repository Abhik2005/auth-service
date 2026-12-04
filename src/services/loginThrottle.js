'use strict';

const { config } = require('../config');
const { getRedis } = require('../config/redis');
const { hmac } = require('../utils/crypto');
const logger = require('../config/logger');
const metrics = require('../config/metrics');

const memory = new Map();
const MAX_TRACKED = 10000;
let lastFallbackWarnAt = 0;

function recordRedisFallback(op, error) {
  metrics.inc('redis_fallback_total', { component: 'login_throttle', op });
  const now = Date.now();
  if (now - lastFallbackWarnAt >= 30000) {
    lastFallbackWarnAt = now;
    logger.warn('Redis throttle unavailable; falling back to process memory', {
      op,
      error: error?.message,
    });
  }
}

/**
 * Throttle keys are namespaced by scope so that independent controls do not
 * share a budget:
 *
 * - `login`    keyed by account email. The address is deliberately excluded so
 *              a distributed attack that rotates source addresses still
 *              accumulates failures against the target account. Per-IP abuse is
 *              capped separately by the HTTP rate limiter.
 * - `reauth`   keyed by user id, for endpoints that re-verify the current
 *              password or a TOTP code while the caller already holds a
 *              session (change-password, MFA enrollment/disable). Keeping this
 *              apart means a stolen access token cannot brute-force the
 *              password, and cannot lock the victim out of logging in either.
 */
const LOGIN_SCOPE = 'login';
const REAUTH_SCOPE = 'reauth';
const MFA_SCOPE = 'mfa';

const ATTEMPTS_SUFFIX = ':attempts';
const LOCK_SUFFIX = ':lock';

/**
 * Atomically claims one attempt slot and reports whether the caller may
 * proceed. The counter increment and the lock transition happen in a single
 * backend operation, so a burst of parallel requests cannot all read the same
 * stale counter and slip past the limit. Called *before* the expensive
 * credential check, so concurrency is bounded to `maxAttempts` verifications
 * rather than one per request.
 *
 * Returns `1` when the attempt is allowed and `0` when it is refused.
 */
const RESERVE_SCRIPT = `
local maxAttempts = tonumber(ARGV[1])
local lockMs = tonumber(ARGV[2])
if redis.call('EXISTS', KEYS[2]) == 1 then
  return 0
end
local attempts = redis.call('INCR', KEYS[1])
redis.call('PEXPIRE', KEYS[1], lockMs)
if attempts > maxAttempts then
  redis.call('DEL', KEYS[1])
  redis.call('SET', KEYS[2], '1', 'PX', lockMs)
  return 0
end
return 1
`;

/**
 * Atomically releases one previously reserved attempt slot. Called when the
 * credential check succeeds, so a correct sign-in does not consume the
 * failure budget while still counting every failed attempt. Never goes below
 * zero and is a no-op once the account is locked, so a success arriving after
 * a lock cannot silently unlock it.
 */
const RELEASE_SCRIPT = `
if redis.call('EXISTS', KEYS[2]) == 1 then
  return 0
end
local attempts = tonumber(redis.call('GET', KEYS[1]) or '0')
if attempts <= 0 then
  return 0
end
return redis.call('DECR', KEYS[1])
`;

function keyFor(scope, identifier) {
  return `${scope}:${hmac(String(identifier || '').toLowerCase()).slice(0, 32)}`;
}

function prune() {
  const t = Date.now();
  for (const [k, entry] of memory) {
    if (entry.expiresAt <= t) memory.delete(k);
  }
}

function setMemory(key, entry, ttlMs) {
  prune();
  if (memory.size >= MAX_TRACKED && !memory.has(key)) {
    const oldest = memory.keys().next().value;
    if (oldest !== undefined) memory.delete(oldest);
  }
  memory.set(key, { ...entry, expiresAt: Date.now() + ttlMs });
}

/**
 * In-memory reservation. This function performs no `await` between reading and
 * writing the counter, so within Node's single-threaded event loop it is
 * atomic with respect to other requests.
 */
function reserveMemory(key, maxAttempts, lockMs) {
  const now = Date.now();
  prune();

  const entry = memory.get(key);
  if (entry && entry.lockedUntil > now) return { allowed: false };

  const attempts = (entry?.attempts || 0) + 1;

  if (attempts > maxAttempts) {
    setMemory(key, { attempts: 0, lockedUntil: now + lockMs }, lockMs);
    return { allowed: false };
  }

  setMemory(key, { attempts, lockedUntil: 0 }, lockMs);
  return { allowed: true };
}

async function reserveAttempt(
  scope,
  identifier,
  { maxAttempts = config.security.loginMaxAttempts, lockMs = config.security.loginLockMs } = {},
) {
  const key = keyFor(scope, identifier);
  const redis = getRedis();

  if (redis) {
    try {
      const result = await redis.eval(
        RESERVE_SCRIPT,
        2,
        key + ATTEMPTS_SUFFIX,
        key + LOCK_SUFFIX,
        String(maxAttempts),
        String(Math.max(1, Math.ceil(lockMs))),
      );
      return { allowed: Number(result) === 1 };
    } catch (error) {
      recordRedisFallback('reserve', error);
    }
  }

  return reserveMemory(key, maxAttempts, lockMs);
}

/** In-memory slot release; no `await` between read and write keeps it atomic. */
function releaseMemory(key) {
  prune();
  const entry = memory.get(key);
  if (!entry) return;
  if (entry.lockedUntil > Date.now()) return;
  const attempts = Math.max(0, (entry.attempts || 0) - 1);
  memory.set(key, { ...entry, attempts });
}

async function releaseAttempt(scope, identifier) {
  const key = keyFor(scope, identifier);
  const redis = getRedis();

  if (redis) {
    try {
      await redis.eval(RELEASE_SCRIPT, 2, key + ATTEMPTS_SUFFIX, key + LOCK_SUFFIX);
      return;
    } catch (error) {
      recordRedisFallback('release', error);
    }
  }

  releaseMemory(key);
}

async function isLocked(scope, identifier) {
  const key = keyFor(scope, identifier);
  const redis = getRedis();

  if (redis) {
    try {
      return (await redis.exists(key + LOCK_SUFFIX)) === 1;
    } catch (error) {
      recordRedisFallback('is_locked', error);
    }
  }

  prune();
  const entry = memory.get(key);
  return Boolean(entry && entry.lockedUntil > Date.now());
}

async function clearFailures(scope, identifier) {
  const key = keyFor(scope, identifier);
  const redis = getRedis();

  if (redis) {
    try {
      await redis.del(key + ATTEMPTS_SUFFIX, key + LOCK_SUFFIX);
    } catch (error) {
      recordRedisFallback('clear', error);
    }
  }

  memory.delete(key);
}

function clearAll() {
  memory.clear();
}

module.exports = {
  reserveAttempt,
  releaseAttempt,
  isLocked,
  clearFailures,
  clearAll,
  LOGIN_SCOPE,
  REAUTH_SCOPE,
  MFA_SCOPE,
};
