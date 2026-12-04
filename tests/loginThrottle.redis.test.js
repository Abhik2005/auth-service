'use strict';

/**
 * Exercises loginThrottle against a real Redis server rather than a mock.
 *
 * The mocked suite in infra.test.js proves the module calls the right commands;
 * this suite proves the Lua scripts themselves behave correctly on a real
 * server, including the property the whole design rests on: parallel callers
 * across separate processes cannot exceed the attempt budget.
 *
 * Point REDIS_TEST_URL at a disposable Redis if 127.0.0.1:6379 is not it. The
 * suite skips itself when no server is reachable so `npm test` stays green on
 * machines without one.
 */

const { execFileSync, spawn } = require('child_process');

const REDIS_URL = process.env.REDIS_TEST_URL || 'redis://127.0.0.1:6379';

function redisReachable(url) {
  const probe = `
    const Redis = require('ioredis');
    const c = new Redis(process.argv[1], {
      lazyConnect: true,
      maxRetriesPerRequest: 1,
      connectTimeout: 1500,
      retryStrategy: () => null,
    });
    c.connect().then(() => c.ping()).then(() => c.quit()).then(() => process.exit(0)).catch(() => process.exit(1));
  `;
  try {
    execFileSync(process.execPath, ['-e', probe, url], { timeout: 10000, stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

const describeRedis = redisReachable(REDIS_URL) ? describe : describe.skip;

function waitForReady(client, timeoutMs = 10000) {
  if (client.status === 'ready') return Promise.resolve();
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`redis did not become ready within ${timeoutMs}ms (status=${client.status})`));
    }, timeoutMs);
    function cleanup() {
      clearTimeout(timer);
      client.removeListener('ready', onReady);
      client.removeListener('error', onError);
    }
    function onReady() {
      cleanup();
      resolve();
    }
    function onError(error) {
      cleanup();
      reject(error);
    }
    client.once('ready', onReady);
    client.once('error', onError);
  });
}

describeRedis('loginThrottle on a real redis server', () => {
  let throttle;
  let redis;
  let hmac;
  const usedIdentifiers = [];

  const MAX = 5;
  const LOCK_MS = 15 * 60 * 1000;

  function uniqueId(label) {
    const id = `${label}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    usedIdentifiers.push(id);
    return id;
  }

  function keysFor(scope, identifier) {
    const base = `${scope}:${hmac(String(identifier).toLowerCase()).slice(0, 32)}`;
    return { attempts: `${base}:attempts`, lock: `${base}:lock` };
  }

  beforeAll(async () => {
    process.env.REDIS_URL = REDIS_URL;
    jest.resetModules();

    throttle = require('../src/services/loginThrottle');
    hmac = require('../src/utils/crypto').hmac;
    redis = require('../src/config/redis').getRedis();
    expect(redis).not.toBeNull();
    // The production client uses enableOfflineQueue:false, so any command sent
    // before the socket is ready throws. Wait for the connection instead of
    // racing it, otherwise the throttle would silently fall back to memory and
    // this suite would pass against the wrong backend.
    await waitForReady(redis);
    await redis.ping();
  });

  afterEach(async () => {
    for (const id of usedIdentifiers.splice(0)) {
      const { attempts, lock } = keysFor(throttle.LOGIN_SCOPE, id);
      const { attempts: ra, lock: rl } = keysFor(throttle.REAUTH_SCOPE, id);
      const { attempts: ma, lock: ml } = keysFor(throttle.MFA_SCOPE, id);
      await redis.del(attempts, lock, ra, rl, ma, ml);
    }
  });

  afterAll(async () => {
    await require('../src/config/redis').closeRedis();
    delete process.env.REDIS_URL;
    jest.resetModules();
  });

  it('stores counters and locks in redis, not in process memory', async () => {
    const id = uniqueId('backend');
    const { allowed } = await throttle.reserveAttempt(throttle.LOGIN_SCOPE, id);
    expect(allowed).toBe(true);

    const { attempts } = keysFor(throttle.LOGIN_SCOPE, id);
    expect(await redis.exists(attempts)).toBe(1);
    expect(Number(await redis.get(attempts))).toBe(1);
  });

  it('allows exactly maxAttempts and locks on the next one', async () => {
    const id = uniqueId('budget');
    const results = [];
    for (let i = 0; i < MAX + 1; i += 1) {
      results.push((await throttle.reserveAttempt(throttle.LOGIN_SCOPE, id)).allowed);
    }

    expect(results.slice(0, MAX)).toEqual(Array(MAX).fill(true));
    expect(results[MAX]).toBe(false);
    expect(await throttle.isLocked(throttle.LOGIN_SCOPE, id)).toBe(true);
  });

  it('keeps the attempt window alive while attempts keep arriving', async () => {
    const id = uniqueId('sliding');
    await throttle.reserveAttempt(throttle.LOGIN_SCOPE, id);
    const { attempts } = keysFor(throttle.LOGIN_SCOPE, id);

    const firstTtl = await redis.pttl(attempts);
    expect(firstTtl).toBeGreaterThan(0);
    expect(firstTtl).toBeLessThanOrEqual(LOCK_MS);

    await new Promise((resolve) => setTimeout(resolve, 1200));

    // Without a refresh the TTL would have decayed by the elapsed time.
    const decayedTtl = await redis.pttl(attempts);
    expect(decayedTtl).toBeLessThan(firstTtl);

    await throttle.reserveAttempt(throttle.LOGIN_SCOPE, id);

    // Every attempt re-arms the full window, so a slow drip cannot outlast the
    // counter by waiting out the window between guesses.
    const refreshedTtl = await redis.pttl(attempts);
    expect(refreshedTtl).toBeGreaterThan(decayedTtl);
    expect(refreshedTtl).toBeGreaterThan(LOCK_MS - 1000);
  });

  it('cannot release a slot once the account is locked', async () => {
    const id = uniqueId('release-locked');
    for (let i = 0; i < MAX + 1; i += 1) {
      await throttle.reserveAttempt(throttle.LOGIN_SCOPE, id);
    }
    expect(await throttle.isLocked(throttle.LOGIN_SCOPE, id)).toBe(true);

    await throttle.releaseAttempt(throttle.LOGIN_SCOPE, id);

    expect(await throttle.isLocked(throttle.LOGIN_SCOPE, id)).toBe(true);
    expect((await throttle.reserveAttempt(throttle.LOGIN_SCOPE, id)).allowed).toBe(false);
  });

  it('releases a reserved slot without unlocking', async () => {
    const id = uniqueId('release-free');
    for (let i = 0; i < 3; i += 1) {
      await throttle.reserveAttempt(throttle.LOGIN_SCOPE, id);
    }
    await throttle.releaseAttempt(throttle.LOGIN_SCOPE, id);

    const { attempts } = keysFor(throttle.LOGIN_SCOPE, id);
    expect(Number(await redis.get(attempts))).toBe(2);
  });

  it('separates budgets per scope on the same identifier', async () => {
    const id = uniqueId('scope');
    for (let i = 0; i < MAX + 1; i += 1) {
      await throttle.reserveAttempt(throttle.REAUTH_SCOPE, id);
    }

    expect(await throttle.isLocked(throttle.REAUTH_SCOPE, id)).toBe(true);
    expect((await throttle.reserveAttempt(throttle.LOGIN_SCOPE, id)).allowed).toBe(true);
    expect((await throttle.reserveAttempt(throttle.MFA_SCOPE, id)).allowed).toBe(true);
  });

  it('bounds a parallel in-process burst to maxAttempts', async () => {
    const id = uniqueId('burst-local');
    const CONCURRENCY = 40;

    const results = await Promise.all(
      Array.from({ length: CONCURRENCY }, () =>
        throttle.reserveAttempt(throttle.LOGIN_SCOPE, id).then((r) => r.allowed),
      ),
    );

    expect(results.filter(Boolean)).toHaveLength(MAX);
  });

  it('bounds a burst from separate processes sharing one redis', async () => {
    const id = uniqueId('burst-multi');
    const WORKERS = 6;
    const PER_WORKER = 3;
    const startAt = Date.now() + 2000;

    const workerPath = require('path').join(__dirname, 'redis-throttle-worker.js');
    const scopeKey = `login:${hmac(id.toLowerCase()).slice(0, 32)}`;

    const runs = Array.from(
      { length: WORKERS },
      () =>
        new Promise((resolve, reject) => {
          const child = spawn(
            process.execPath,
            [
              workerPath,
              REDIS_URL,
              'login',
              hmac(id.toLowerCase()).slice(0, 32),
              String(startAt),
              String(PER_WORKER),
            ],
            { stdio: ['ignore', 'pipe', 'pipe'] },
          );

          let stdout = '';
          let stderr = '';
          child.stdout.on('data', (chunk) => {
            stdout += chunk;
          });
          child.stderr.on('data', (chunk) => {
            stderr += chunk;
          });
          child.on('error', reject);
          child.on('close', (code) => {
            if (code !== 0) return reject(new Error(`worker exited ${code}: ${stderr}`));
            try {
              return resolve(JSON.parse(stdout));
            } catch {
              return reject(new Error(`unparseable worker output: ${stdout}`));
            }
          });
        }),
    );

    const results = await Promise.all(runs);
    const totalAllowed = results.reduce((sum, r) => sum + r.allowed, 0);

    // Every worker asks for PER_WORKER slots at the same instant; only MAX may
    // ever be granted across the whole fleet.
    expect(totalAllowed).toBe(MAX);
    expect(await redis.exists(`${scopeKey}:lock`)).toBe(1);
  });
});
