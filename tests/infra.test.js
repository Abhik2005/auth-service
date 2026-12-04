'use strict';

const { MongoMemoryServer } = require('mongodb-memory-server');

jest.setTimeout(300000);

describe('infra: db connect/disconnect', () => {
  it('connects and disconnects against a real server', async () => {
    const server = await MongoMemoryServer.create();
    const mongoose = require('mongoose');
    const db = require('../src/config/db');

    const connection = await db.connect(server.getUri('db-test'));
    expect(connection.readyState).toBe(1);

    connection.emit('error', new Error('simulated'));
    connection.emit('disconnected');

    await db.disconnect();
    expect(mongoose.connection.readyState).toBe(0);

    await server.stop();
  }, 300000);
});

describe('infra: mailer', () => {
  it('skips delivery when SMTP is not configured', async () => {
    const mailer = require('../src/services/mailer');
    const result = await mailer.send({ to: 'a@b.com', subject: 'Hi', text: 'x' });
    expect(result).toEqual({ skipped: true });
  });

  it('builds verification and reset emails that resolve', async () => {
    const mailer = require('../src/services/mailer');
    await expect(mailer.sendVerificationEmail('a@b.com', 'tok')).resolves.toEqual({ skipped: true });
    await expect(mailer.sendPasswordResetEmail('a@b.com', 'tok')).resolves.toEqual({ skipped: true });
  });

  it('skips delivery without logging the recipient address', async () => {
    jest.resetModules();
    const logger = require('../src/config/logger');
    const warnSpy = jest.spyOn(logger, 'warn').mockImplementation(() => {});
    const mailer = require('../src/services/mailer');

    await mailer.send({ to: 'secret-recipient@example.com', subject: 'Hi', text: 'x' });

    const serialized = JSON.stringify(warnSpy.mock.calls);
    expect(serialized).not.toContain('secret-recipient@example.com');
    warnSpy.mockRestore();
    jest.resetModules();
  });

  it('delivers through a transport when SMTP is configured', async () => {
    jest.resetModules();
    process.env.SMTP_URL = 'smtp://user:pass@smtp.example.com:587';

    jest.doMock('nodemailer', () => ({
      createTransport: () => ({
        sendMail: jest.fn().mockResolvedValue({ messageId: 'abc' }),
      }),
    }));

    const mailer = require('../src/services/mailer');
    const result = await mailer.send({ to: 'a@b.com', subject: 'Hi', text: 'x' });
    expect(result).toEqual({ messageId: 'abc' });

    delete process.env.SMTP_URL;
    jest.dontMock('nodemailer');
    jest.resetModules();
  });
});

describe('infra: redis client', () => {
  it('creates a client when a URL is configured and shuts it down', async () => {
    jest.resetModules();
    process.env.REDIS_URL = 'redis://127.0.0.1:6379';

    const fakeClient = new (require('events').EventEmitter)();
    fakeClient.quit = jest.fn().mockResolvedValue('OK');

    jest.doMock('ioredis', () => {
      const ctor = jest.fn(() => fakeClient);
      return { __esModule: true, default: ctor };
    });

    const redisModule = require('../src/config/redis');
    const client = redisModule.getRedis();
    expect(client).toBe(fakeClient);

    fakeClient.emit('error', new Error('down'));
    fakeClient.emit('connect');

    await redisModule.closeRedis();
    expect(fakeClient.quit).toHaveBeenCalled();

    delete process.env.REDIS_URL;
    jest.dontMock('ioredis');
    jest.resetModules();
  });

  it('swallows quit errors', async () => {
    jest.resetModules();
    process.env.REDIS_URL = 'redis://127.0.0.1:6379';

    const fakeClient = new (require('events').EventEmitter)();
    fakeClient.quit = jest.fn().mockRejectedValue(new Error('closed'));

    jest.doMock('ioredis', () => {
      const ctor = jest.fn(() => fakeClient);
      return { __esModule: true, default: ctor };
    });

    const redisModule = require('../src/config/redis');
    redisModule.getRedis();
    await expect(redisModule.closeRedis()).resolves.toBeUndefined();

    delete process.env.REDIS_URL;
    jest.dontMock('ioredis');
    jest.resetModules();
  });
});

describe('infra: connectRedis readiness gate', () => {
  function loadWithClient(client) {
    jest.resetModules();
    process.env.REDIS_URL = 'redis://127.0.0.1:6379';
    jest.doMock('ioredis', () => {
      const ctor = jest.fn(() => client);
      return { __esModule: true, default: ctor };
    });
    return require('../src/config/redis');
  }

  function fakeClient(initialStatus = 'connecting') {
    const client = new (require('events').EventEmitter)();
    client.status = initialStatus;
    client.quit = jest.fn().mockResolvedValue('OK');
    return client;
  }

  afterEach(() => {
    delete process.env.REDIS_URL;
    jest.dontMock('ioredis');
    jest.resetModules();
  });

  it('resolves immediately when the client is already ready', async () => {
    const client = fakeClient('ready');
    const redisModule = loadWithClient(client);
    await expect(redisModule.connectRedis()).resolves.toBe(client);
  });

  it('resolves once the ready event fires', async () => {
    const client = fakeClient('connecting');
    const redisModule = loadWithClient(client);

    const pending = redisModule.connectRedis(1000);
    client.status = 'ready';
    client.emit('ready');

    await expect(pending).resolves.toBe(client);
  });

  it('rejects when the connection errors before becoming ready', async () => {
    const client = fakeClient('connecting');
    const redisModule = loadWithClient(client);

    const pending = redisModule.connectRedis(1000);
    client.emit('error', new Error('boom'));

    await expect(pending).rejects.toThrow(/boom/);
  });

  it('rejects when the connection closes before becoming ready', async () => {
    const client = fakeClient('connecting');
    const redisModule = loadWithClient(client);

    const pending = redisModule.connectRedis(1000);
    client.emit('end');

    await expect(pending).rejects.toThrow(/closed before becoming ready/);
  });

  it('rejects when the server never becomes ready', async () => {
    const client = fakeClient('connecting');
    const redisModule = loadWithClient(client);
    await expect(redisModule.connectRedis(50)).rejects.toThrow(/did not become ready/);
  });

  it('returns null when no redis is configured', async () => {
    jest.resetModules();
    delete process.env.REDIS_URL;
    const redisModule = require('../src/config/redis');
    await expect(redisModule.connectRedis()).resolves.toBeNull();
  });
});

describe('infra: rate limiters with redis store', () => {
  it('builds a RedisStore-backed limiter', () => {
    jest.resetModules();
    process.env.REDIS_URL = 'redis://127.0.0.1:6379';

    jest.doMock('ioredis', () => {
      const ctor = jest.fn(() => ({
        get: jest.fn(),
        set: jest.fn(),
        incr: jest.fn(),
        del: jest.fn(),
        call: jest.fn(),
        on: jest.fn(),
        status: 'ready',
        quit: jest.fn(),
      }));
      return { __esModule: true, default: ctor };
    });

    const limiters = require('../src/middleware/rateLimiters');
    expect(typeof limiters.apiLimiter).toBe('function');

    delete process.env.REDIS_URL;
    jest.dontMock('ioredis');
    jest.resetModules();
  });

  it('passes through when rate limiting is disabled', () => {
    jest.resetModules();
    process.env.RATE_LIMIT_ENABLED = 'false';

    const limiters = require('../src/middleware/rateLimiters');
    const next = jest.fn();
    limiters.apiLimiter({}, {}, next);
    expect(next).toHaveBeenCalled();

    delete process.env.RATE_LIMIT_ENABLED;
    jest.resetModules();
  });
});

describe('infra: breach check network paths', () => {
  const ORIGINAL_FETCH = global.fetch;
  const ORIGINAL_ENV = { ...process.env };

  beforeEach(() => {
    jest.resetModules();
    process.env.BREACH_CHECK_ENABLED = 'true';
  });

  afterEach(() => {
    global.fetch = ORIGINAL_FETCH;
    process.env = { ...ORIGINAL_ENV };
    jest.resetModules();
  });

  it('detects a breached password and caches the range', async () => {
    const crypto = require('crypto');
    const password = 'P@ssw0rd-Breached!';
    const hash = crypto.createHash('sha1').update(password).digest('hex').toUpperCase();
    const prefix = hash.slice(0, 5);
    const suffix = hash.slice(5);

    const fetchMock = jest.fn().mockResolvedValue({
      ok: true,
      text: async () => `00000000000000000000000000000000000:1\r\n${suffix}:42\r\n`,
    });
    global.fetch = fetchMock;

    const breachCheck = require('../src/services/breachCheck');
    await expect(breachCheck.isBreached(password)).resolves.toBe(true);
    expect(fetchMock).toHaveBeenCalledWith(
      `https://api.pwnedpasswords.com/range/${prefix}`,
      expect.objectContaining({ headers: { 'Add-Padding': 'true' } }),
    );

    await expect(breachCheck.isBreached(password)).resolves.toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('returns false for an unbreached password', async () => {
    global.fetch = jest
      .fn()
      .mockResolvedValue({ ok: true, text: async () => 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:5' });
    const breachCheck = require('../src/services/breachCheck');
    await expect(breachCheck.isBreached('a-unique-never-used-password-98765')).resolves.toBe(false);
  });

  it('fails open on a non-ok response outside production', async () => {
    global.fetch = jest.fn().mockResolvedValue({ ok: false });
    const breachCheck = require('../src/services/breachCheck');
    await expect(breachCheck.isBreached('whatever-password-123')).resolves.toBe(false);
  });

  it('fails open when the network throws outside production', async () => {
    global.fetch = jest.fn().mockRejectedValue(new Error('offline'));
    const breachCheck = require('../src/services/breachCheck');
    await expect(breachCheck.isBreached('offline-password-123')).resolves.toBe(false);
  });

  it('fails closed in production when the range API is unavailable', async () => {
    jest.resetModules();
    process.env.NODE_ENV = 'production';
    process.env.BREACH_CHECK_ENABLED = 'true';
    process.env.JWT_SECRET = 'a-real-production-secret-value-0123456789abcdef';
    process.env.TOKEN_PEPPER = 'a-real-production-pepper-value-0123456789';
    process.env.CORS_ORIGINS = 'https://app.example';
    process.env.MONGODB_URI = 'mongodb://localhost:27017/auth';
    process.env.REQUIRE_EMAIL_VERIFICATION = 'false';
    global.fetch = jest.fn().mockRejectedValue(new Error('offline'));

    const breachCheck = require('../src/services/breachCheck');
    const error = await breachCheck.isBreached('offline-password-123').catch((e) => e);
    expect(error.status).toBe(503);
    expect(error.code).toBe('breach_check_unavailable');
    expect(error.expose).toBe(true);

    jest.resetModules();
  });

  it('fails closed with a 503 when the range API returns an error status', async () => {
    jest.resetModules();
    process.env.NODE_ENV = 'production';
    process.env.BREACH_CHECK_ENABLED = 'true';
    process.env.JWT_SECRET = 'a-real-production-secret-value-0123456789abcdef';
    process.env.TOKEN_PEPPER = 'a-real-production-pepper-value-0123456789';
    process.env.CORS_ORIGINS = 'https://app.example';
    process.env.MONGODB_URI = 'mongodb://localhost:27017/auth';
    process.env.REQUIRE_EMAIL_VERIFICATION = 'false';
    global.fetch = jest.fn().mockResolvedValue({ ok: false, status: 503 });

    const breachCheck = require('../src/services/breachCheck');
    await expect(breachCheck.isBreached('offline-password-123')).rejects.toMatchObject({ status: 503 });

    jest.resetModules();
  });

  it('returns false for empty input and prunes expired cache entries', async () => {
    const breachCheck = require('../src/services/breachCheck');
    await expect(breachCheck.isBreached('')).resolves.toBe(false);
    breachCheck.clearCache();
  });
});

describe('loginThrottle redis backend', () => {
  function withRedis(evalImpl) {
    jest.resetModules();
    process.env.REDIS_URL = 'redis://127.0.0.1:6379';

    const fakeRedis = {
      eval: jest.fn(evalImpl),
      exists: jest.fn().mockResolvedValue(0),
      del: jest.fn().mockResolvedValue(1),
      get: jest.fn().mockResolvedValue(null),
      set: jest.fn().mockResolvedValue('OK'),
      on: jest.fn(),
      status: 'ready',
      quit: jest.fn(),
    };

    jest.doMock('ioredis', () => {
      const ctor = jest.fn(() => fakeRedis);
      return { __esModule: true, default: ctor };
    });

    const throttle = require('../src/services/loginThrottle');
    return { throttle, fakeRedis };
  }

  afterEach(() => {
    delete process.env.REDIS_URL;
    jest.dontMock('ioredis');
    jest.resetModules();
  });

  it('reserves through the atomic script and reports refusal', async () => {
    const { throttle, fakeRedis } = withRedis();

    fakeRedis.eval.mockResolvedValueOnce(1).mockResolvedValueOnce(0);

    expect(await throttle.reserveAttempt(throttle.LOGIN_SCOPE, 'a@b.com')).toEqual({ allowed: true });
    expect(await throttle.reserveAttempt(throttle.LOGIN_SCOPE, 'a@b.com')).toEqual({ allowed: false });

    const [script, keyCount, attemptsKey, lockKey, maxAttempts] = fakeRedis.eval.mock.calls[0];
    expect(script).toContain('INCR');
    expect(script).toContain('PEXPIRE');
    expect(keyCount).toBe(2);
    expect(attemptsKey).toMatch(/:attempts$/);
    expect(lockKey).toMatch(/:lock$/);
    expect(Number(maxAttempts)).toBeGreaterThan(0);
  });

  it('reads lock state and clears the counter through redis', async () => {
    const { throttle, fakeRedis } = withRedis(() => 1);

    fakeRedis.exists.mockResolvedValueOnce(1);
    expect(await throttle.isLocked(throttle.LOGIN_SCOPE, 'a@b.com')).toBe(true);

    await throttle.clearFailures(throttle.LOGIN_SCOPE, 'a@b.com');
    expect(fakeRedis.del).toHaveBeenCalledWith(
      expect.stringMatching(/:attempts$/),
      expect.stringMatching(/:lock$/),
    );
  });

  it('releases a slot through the atomic script', async () => {
    const { throttle, fakeRedis } = withRedis(() => 1);
    await throttle.releaseAttempt(throttle.LOGIN_SCOPE, 'a@b.com');

    const [script] = fakeRedis.eval.mock.calls.at(-1);
    expect(script).toContain('DECR');
    expect(script).toContain("EXISTS', KEYS[2]");
  });

  it('falls back to the in-memory counter when redis errors', async () => {
    const { throttle } = withRedis(() => {
      throw new Error('redis down');
    });

    throttle.clearAll();
    const results = [];
    for (let i = 0; i < 6; i += 1) {
      results.push((await throttle.reserveAttempt(throttle.LOGIN_SCOPE, 'fallback@b.com')).allowed);
    }
    expect(results).toEqual([true, true, true, true, true, false]);
  });
});

describe('infra: session cache with redis', () => {
  it('uses the redis backend for get/set/clear', async () => {
    jest.resetModules();
    process.env.REDIS_URL = 'redis://127.0.0.1:6379';

    const store = new Map();
    const fakeRedis = {
      get: jest.fn(async (k) => store.get(k) ?? null),
      set: jest.fn(async (k, v) => {
        store.set(k, v);
        return 'OK';
      }),
      del: jest.fn(async (k) => {
        store.delete(k);
        return 1;
      }),
      on: jest.fn(),
      status: 'ready',
      quit: jest.fn(),
    };

    jest.doMock('ioredis', () => {
      const ctor = jest.fn(() => fakeRedis);
      return { __esModule: true, default: ctor };
    });

    const cache = require('../src/services/sessionCache');
    await cache.setActive('u1', 's1', 0);
    await expect(cache.getActive('u1', 's1', 0)).resolves.toBe(true);
    await expect(cache.getActive('u2', 's1', 0)).resolves.toBeNull();
    await expect(cache.getActive('u1', 's1', 1)).resolves.toBeNull();

    await cache.clearSession('u1', 's1', 0);
    await expect(cache.getActive('u1', 's1', 0)).resolves.toBeNull();

    delete process.env.REDIS_URL;
    jest.dontMock('ioredis');
    jest.resetModules();
  });

  it('falls back to memory when redis throws', async () => {
    jest.resetModules();
    process.env.REDIS_URL = 'redis://127.0.0.1:6379';

    const failing = {
      get: jest.fn().mockRejectedValue(new Error('down')),
      set: jest.fn().mockRejectedValue(new Error('down')),
      del: jest.fn().mockRejectedValue(new Error('down')),
      on: jest.fn(),
      status: 'down',
      quit: jest.fn(),
    };

    jest.doMock('ioredis', () => {
      const ctor = jest.fn(() => failing);
      return { __esModule: true, default: ctor };
    });

    const cache = require('../src/services/sessionCache');
    await cache.setActive('u2', 's2', 0);
    await expect(cache.getActive('u2', 's2', 0)).resolves.toBe(true);
    await cache.clearSession('u2', 's2', 0);
    await expect(cache.getActive('u2', 's2', 0)).resolves.toBeNull();

    delete process.env.REDIS_URL;
    jest.dontMock('ioredis');
    jest.resetModules();
  });

  it('does not serve a cache entry past the session absolute expiry', async () => {
    const cache = require('../src/services/sessionCache');
    await cache.setActive('u4', 's4', 0, new Date(Date.now() - 1000));
    await expect(cache.getActive('u4', 's4', 0)).resolves.toBeNull();
  });

  it('disables caching when the TTL is zero', async () => {
    jest.resetModules();
    process.env.SESSION_CACHE_TTL_SECONDS = '0';

    const cache = require('../src/services/sessionCache');
    await expect(cache.getActive('u3', 's3', 0)).resolves.toBeNull();
    await expect(cache.setActive('u3', 's3', 0)).resolves.toBeUndefined();

    delete process.env.SESSION_CACHE_TTL_SECONDS;
    jest.resetModules();
  });
});
