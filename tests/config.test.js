'use strict';

describe('config schema', () => {
  const ORIGINAL = { ...process.env };

  afterEach(() => {
    process.env = { ...ORIGINAL };
    jest.resetModules();
  });

  function load() {
    return require('../src/config');
  }

  it('fills defaults and parses lists', () => {
    process.env.CORS_ORIGINS = 'https://a.example, https://b.example ,';
    jest.resetModules();
    const { config } = load();
    expect(config.corsOrigins).toEqual(['https://a.example', 'https://b.example']);
    expect(config.jwt.accessTtl).toBe('15m');
    expect(config.security.maxSessionsPerUser).toBe(10);
  });

  it('rejects a short JWT secret', () => {
    process.env.JWT_SECRET = 'too-short';
    jest.resetModules();
    expect(() => load()).toThrow(/JWT_SECRET/);
  });

  it('rejects an invalid MongoDB URI', () => {
    process.env.MONGODB_URI = 'not-a-mongo-uri';
    jest.resetModules();
    expect(() => load()).toThrow(/MONGODB_URI/);
  });

  it('rejects placeholder secrets in production', () => {
    process.env.NODE_ENV = 'production';
    process.env.JWT_SECRET = 'replace-me-with-a-long-random-secret-at-least-32-chars';
    process.env.CORS_ORIGINS = 'https://app.example';
    jest.resetModules();
    expect(() => load()).toThrow(/JWT_SECRET must be replaced/);
  });

  it('rejects an empty CORS allow-list in production', () => {
    process.env.NODE_ENV = 'production';
    process.env.JWT_SECRET = 'a-real-production-secret-value-0123456789abcdef';
    process.env.TOKEN_PEPPER = 'a-real-production-pepper-value-0123456789';
    process.env.CORS_ORIGINS = '';
    jest.resetModules();
    expect(() => load()).toThrow(/CORS_ORIGINS must be configured/);
  });

  it('accepts a valid production config', () => {
    process.env.NODE_ENV = 'production';
    process.env.JWT_SECRET = 'a-real-production-secret-value-0123456789abcdef';
    process.env.TOKEN_PEPPER = 'a-real-production-pepper-value-0123456789';
    process.env.CORS_ORIGINS = 'https://app.example';
    process.env.SMTP_URL = 'smtp://user:pass@smtp.example.com:587';
    process.env.APP_URL = 'https://app.example';
    delete process.env.REQUIRE_EMAIL_VERIFICATION;
    jest.resetModules();
    const { config, requiresEmailVerification } = load();
    expect(config.isProduction).toBe(true);
    expect(requiresEmailVerification()).toBe(true);
  });

  it('rejects low-entropy production secrets', () => {
    process.env.NODE_ENV = 'production';
    process.env.JWT_SECRET = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    process.env.TOKEN_PEPPER = 'a-real-production-pepper-value-0123456789';
    process.env.CORS_ORIGINS = 'https://app.example';
    jest.resetModules();
    expect(() => load()).toThrow(/high-entropy/);
  });

  it('requires SMTP when verification is enforced in production', () => {
    process.env.NODE_ENV = 'production';
    process.env.JWT_SECRET = 'a-real-production-secret-value-0123456789abcdef';
    process.env.TOKEN_PEPPER = 'a-real-production-pepper-value-0123456789';
    process.env.CORS_ORIGINS = 'https://app.example';
    process.env.SMTP_URL = '';
    process.env.APP_URL = 'https://app.example';
    delete process.env.REQUIRE_EMAIL_VERIFICATION;
    jest.resetModules();
    expect(() => load()).toThrow(/SMTP_URL is required/);
  });

  it('honours an explicit REQUIRE_EMAIL_VERIFICATION flag', () => {
    process.env.REQUIRE_EMAIL_VERIFICATION = 'false';
    jest.resetModules();
    const { requiresEmailVerification } = load();
    expect(requiresEmailVerification()).toBe(false);
  });
});

describe('AppError', () => {
  const { AppError } = require('../src/utils/AppError');

  it('builds typed errors with exposed flags', () => {
    expect(AppError.conflict('dupe', 'dupe_code')).toMatchObject({
      status: 409,
      code: 'dupe_code',
      message: 'dupe',
      expose: true,
    });
    expect(AppError.badRequest('x', 'c', ['d']).details).toEqual(['d']);
    expect(AppError.unauthorized().status).toBe(401);
    expect(AppError.forbidden().status).toBe(403);
    expect(AppError.notFound().status).toBe(404);
    expect(AppError.tooMany().status).toBe(429);
    expect(new AppError('boom').expose).toBe(false);
  });
});

describe('db module', () => {
  it('wraps connect and disconnect', async () => {
    const mongoose = require('mongoose');
    const connectSpy = jest.spyOn(mongoose, 'connect').mockResolvedValue({});
    jest.spyOn(mongoose.connection, 'on').mockReturnValue(mongoose.connection);
    const closeSpy = jest.spyOn(mongoose.connection, 'close').mockResolvedValue();

    const db = require('../src/config/db');
    await db.connect('mongodb://127.0.0.1:27017/x');
    await db.disconnect();

    expect(connectSpy).toHaveBeenCalled();
    expect(closeSpy).toHaveBeenCalled();
    connectSpy.mockRestore();
    closeSpy.mockRestore();
  });
});

describe('redis module', () => {
  it('returns null when no URL is configured', () => {
    const { getRedis } = require('../src/config/redis');
    expect(getRedis()).toBeNull();
  });

  it('closes cleanly when nothing is connected', async () => {
    const { closeRedis } = require('../src/config/redis');
    await expect(closeRedis()).resolves.toBeUndefined();
  });
});
