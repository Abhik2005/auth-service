'use strict';

const crypto = require('crypto');
const { config } = require('../config');
const { AppError } = require('../utils/AppError');

const cache = new Map();
const CACHE_TTL_MS = 6 * 60 * 60 * 1000;
const MAX_CACHE_ENTRIES = 5000;
const TIMEOUT_MS = 2000;

function sha1(value) {
  return crypto.createHash('sha1').update(value).digest('hex').toUpperCase();
}

function prune() {
  const t = Date.now();
  for (const [k, v] of cache) if (v.expiresAt <= t) cache.delete(k);
  while (cache.size > MAX_CACHE_ENTRIES) {
    const oldest = cache.keys().next().value;
    if (oldest === undefined) break;
    cache.delete(oldest);
  }
}

/**
 * Checks a password against the Have I Been Pwned range API using k-anonymity.
 * Only the first 5 characters of the SHA-1 hash ever leave the process.
 *
 * Fail-closed in production: if the range API cannot be reached the password is
 * treated as unacceptable rather than silently accepted, so an outage cannot
 * disable the control. Outside production it fails open to keep local flows
 * usable without network access.
 */
async function isBreached(password) {
  if (!password) return false;
  if (!config.breachCheck) return false;

  const hash = sha1(password);
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);

  prune();
  const cached = cache.get(prefix);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.suffixes.has(suffix);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      signal: controller.signal,
      headers: { 'Add-Padding': 'true' },
    });
    if (!res.ok) return failUnavailable();

    const text = await res.text();
    const suffixes = new Set(
      text
        .split('\n')
        .map((line) => line.trim().split(':')[0])
        .filter(Boolean),
    );
    prune();
    cache.set(prefix, { suffixes, expiresAt: Date.now() + CACHE_TTL_MS });
    return suffixes.has(suffix);
  } catch {
    return failUnavailable();
  } finally {
    clearTimeout(timer);
  }
}

function failUnavailable() {
  if (config.isProduction) {
    throw AppError.serviceUnavailable(
      'Password breach screening is temporarily unavailable, please try again shortly',
      'breach_check_unavailable',
    );
  }
  return false;
}

function clearCache() {
  cache.clear();
}

module.exports = { isBreached, clearCache };
