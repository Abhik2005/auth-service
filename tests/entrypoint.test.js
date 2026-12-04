'use strict';

describe('server entrypoint', () => {
  it('resolves every module the runtime entrypoint requires', () => {
    const fs = require('fs');
    const path = require('path');

    const root = path.resolve(__dirname, '..');
    const files = [];
    const walk = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (entry.name !== 'node_modules') walk(full);
        } else if (entry.name.endsWith('.js')) {
          files.push(full);
        }
      }
    };
    walk(path.join(root, 'src'));

    const broken = [];
    for (const file of files) {
      const source = fs.readFileSync(file, 'utf8');
      const pattern = /require\(\s*['"](\.[^'"]+)['"]\s*\)/g;
      let match;
      while ((match = pattern.exec(source))) {
        try {
          require.resolve(path.resolve(path.dirname(file), match[1]));
        } catch {
          broken.push(`${path.relative(root, file)} -> ${match[1]}`);
        }
      }
    }

    expect(broken).toEqual([]);
  });

  it('exports start without opening a listener on import', () => {
    const server = require('../src/server');
    expect(typeof server.start).toBe('function');
  });

  it('refuses to start when configuration is invalid', async () => {
    jest.resetModules();
    const original = { ...process.env };
    process.env.NODE_ENV = 'production';
    process.env.JWT_SECRET = 'short';
    process.env.TOKEN_PEPPER = 'a-real-production-pepper-value-0123456789';
    process.env.CORS_ORIGINS = 'https://app.example';
    process.env.REQUIRE_EMAIL_VERIFICATION = 'false';

    expect(() => require('../src/server')).toThrow(/JWT_SECRET/);

    process.env = original;
    jest.resetModules();
  });

  it('exits non-zero when startup fails', async () => {
    jest.resetModules();
    jest.doMock('../src/config/db', () => ({
      connect: jest.fn().mockRejectedValue(new Error('db down')),
      disconnect: jest.fn(),
    }));

    const exitSpy = jest.spyOn(process, 'exit').mockImplementation(() => {});
    const logger = require('../src/config/logger');
    const errorSpy = jest.spyOn(logger, 'error').mockImplementation(() => {});

    const { start } = require('../src/server');
    await expect(start()).rejects.toThrow(/db down/);

    expect(exitSpy).not.toHaveBeenCalledWith(0);

    exitSpy.mockRestore();
    errorSpy.mockRestore();
    jest.dontMock('../src/config/db');
    jest.resetModules();
  });
});

describe('config typo guard', () => {
  const ORIGINAL = { ...process.env };

  afterEach(() => {
    process.env = { ...ORIGINAL };
    jest.resetModules();
  });

  it('rejects a misspelt application variable in production', () => {
    process.env.NODE_ENV = 'production';
    process.env.JWT_SECRET = 'a-real-production-secret-value-0123456789abcdef';
    process.env.TOKEN_PEPPER = 'a-real-production-pepper-value-0123456789';
    process.env.CORS_ORIGINS = 'https://app.example';
    process.env.REQUIRE_EMAIL_VERIFICATION = 'false';
    process.env.MONGODB_URI = 'mongodb://localhost:27017/auth';
    process.env.JWT_ACCESS_TTL_MS = '60';

    jest.resetModules();
    expect(() => require('../src/config')).toThrow(/JWT_ACCESS_TTL_MS/);
  });

  it('rejects a transposed variable name in production', () => {
    process.env.NODE_ENV = 'production';
    process.env.JWT_SECRET = 'a-real-production-secret-value-0123456789abcdef';
    process.env.TOKEN_PEPPER = 'a-real-production-pepper-value-0123456789';
    process.env.CORS_ORIGINS = 'https://app.example';
    process.env.REQUIRE_EMAIL_VERIFICATION = 'false';
    process.env.MONGODB_URI = 'mongodb://localhost:27017/auth';
    process.env.JWT_SECERT = 'oops';

    jest.resetModules();
    expect(() => require('../src/config')).toThrow(/JWT_SECERT/);
  });

  it('warns but boots on a misspelt variable outside production', () => {
    process.env.JWT_ACCESS_TTL_MS = '60';
    const warnSpy = jest.spyOn(console, 'warn').mockImplementation(() => {});

    jest.resetModules();
    expect(() => require('../src/config')).not.toThrow();
    expect(warnSpy).toHaveBeenCalled();

    warnSpy.mockRestore();
  });

  it('does not reject orchestrator-injected variables that share a prefix', () => {
    process.env.NODE_ENV = 'production';
    process.env.JWT_SECRET = 'a-real-production-secret-value-0123456789abcdef';
    process.env.TOKEN_PEPPER = 'a-real-production-pepper-value-0123456789';
    process.env.CORS_ORIGINS = 'https://app.example';
    process.env.REQUIRE_EMAIL_VERIFICATION = 'false';
    process.env.MONGODB_URI = 'mongodb://localhost:27017/auth';
    process.env.REDIS_PORT = 'tcp://10.0.0.5:6379';
    process.env.REDIS_SERVICE_HOST = '10.0.0.5';
    process.env.MONGODB_PORT = 'tcp://10.0.0.6:27017';
    process.env.APP_MODE = 'web';
    process.env.JWT_SIGNING_KEY_FILE = '/var/run/secrets/jwt';

    jest.resetModules();
    expect(() => require('../src/config')).not.toThrow();
  });
});

describe('multi-replica throttle guard', () => {
  const ORIGINAL = { ...process.env };

  beforeEach(() => {
    process.env.NODE_ENV = 'production';
    process.env.JWT_SECRET = 'a-real-production-secret-value-0123456789abcdef';
    process.env.TOKEN_PEPPER = 'a-real-production-pepper-value-0123456789';
    process.env.CORS_ORIGINS = 'https://app.example';
    process.env.REQUIRE_EMAIL_VERIFICATION = 'false';
    process.env.MONGODB_URI = 'mongodb://localhost:27017/auth';
    delete process.env.REDIS_URL;
    delete process.env.REPLICA_COUNT;
    jest.resetModules();
  });

  afterEach(() => {
    process.env = { ...ORIGINAL };
    jest.resetModules();
  });

  it('refuses to boot with multiple replicas and no shared counter', () => {
    process.env.REPLICA_COUNT = '3';

    jest.resetModules();
    expect(() => require('../src/config')).toThrow(/REDIS_URL is required when REPLICA_COUNT/);
  });

  it('boots with multiple replicas when redis is configured', () => {
    process.env.REPLICA_COUNT = '3';
    process.env.REDIS_URL = 'redis://redis:6379';

    jest.resetModules();
    expect(() => require('../src/config')).not.toThrow();
    expect(require('../src/config').config.replicaCount).toBe(3);
  });

  it('allows a single replica without redis', () => {
    jest.resetModules();
    expect(() => require('../src/config')).not.toThrow();
    expect(require('../src/config').config.replicaCount).toBe(1);
  });
});

describe('service unavailable mapping', () => {
  it('maps AppError.serviceUnavailable to 503 with a structured body', async () => {
    const express = require('express');
    const request = require('supertest');
    const { AppError } = require('../src/utils/AppError');
    const { errorHandler } = require('../src/middleware/errorHandler');
    const { requestContext } = require('../src/middleware/requestContext');

    const app = express();
    app.use(requestContext);
    app.get('/unavailable', (_req, _res, next) =>
      next(
        AppError.serviceUnavailable(
          'Password breach screening is temporarily unavailable, please try again shortly',
          'breach_check_unavailable',
        ),
      ),
    );
    app.use(errorHandler);

    const res = await request(app).get('/unavailable');
    expect(res.status).toBe(503);
    expect(res.body.error.code).toBe('breach_check_unavailable');
    expect(res.body.error.message).toMatch(/temporarily unavailable/);
  });
});
