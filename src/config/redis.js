'use strict';

const { config } = require('./index');
const logger = require('./logger');

let client = null;

function getRedis() {
  if (!config.redisUrl) return null;
  if (client) return client;

  const Redis = require('ioredis');
  const RedisCtor = Redis.default || Redis;
  client = new RedisCtor(config.redisUrl, {
    maxRetriesPerRequest: 2,
    enableOfflineQueue: false,
  });
  client.on('error', (error) => logger.warn('Redis error', { error: error.message }));
  client.on('connect', () => logger.info('Redis connected'));
  return client;
}

/**
 * Opens the connection and resolves once the socket is usable.
 *
 * The client is created with `enableOfflineQueue: false` so that a dead Redis
 * fails fast instead of buffering commands. The consequence is that anything
 * issued before the socket is ready throws — including the rate-limit store's
 * startup script upload and the first throttle reservation. Callers therefore
 * await this before building the app so those features are wired to the real
 * backend on the first request rather than silently falling back to per-process
 * memory.
 *
 * Returns `null` when no Redis is configured, and rejects if the connection
 * cannot be established within `timeoutMs`.
 */
async function connectRedis(timeoutMs = 10000) {
  const redis = getRedis();
  if (!redis) return null;
  if (redis.status === 'ready') return redis;

  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`Redis did not become ready within ${timeoutMs}ms`));
    }, timeoutMs);
    timer.unref?.();

    function cleanup() {
      clearTimeout(timer);
      redis.removeListener('ready', onReady);
      redis.removeListener('error', onError);
      redis.removeListener('end', onEnd);
    }
    function onReady() {
      cleanup();
      resolve();
    }
    function onError(error) {
      cleanup();
      reject(error);
    }
    function onEnd() {
      cleanup();
      reject(new Error('Redis connection closed before becoming ready'));
    }

    redis.once('ready', onReady);
    redis.once('error', onError);
    redis.once('end', onEnd);
  });

  return redis;
}

async function closeRedis() {
  if (!client) return;
  try {
    await client.quit();
  } catch {
    /* connection already closed */
  }
  client = null;
}

module.exports = { getRedis, connectRedis, closeRedis };
