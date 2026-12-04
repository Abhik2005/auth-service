'use strict';

process.env.LOG_REQUESTS = 'true';

const express = require('express');
const request = require('supertest');
const { requestContext, routeLabel } = require('../src/middleware/requestContext');
const { notFound, errorHandler } = require('../src/middleware/errorHandler');
const { validate } = require('../src/middleware/validate');
const {
  apiLimiter,
  authLimiter,
  loginLimiter,
  passwordResetLimiter,
} = require('../src/middleware/rateLimiters');
const { csrfProtection } = require('../src/middleware/csrf');
const { asyncHandler } = require('../src/middleware/asyncHandler');
const { AppError } = require('../src/utils/AppError');
const logger = require('../src/config/logger');
const metrics = require('../src/config/metrics');
const Joi = require('joi');

function makeApp() {
  const app = express();
  app.use(requestContext);
  app.use(express.json());
  return app;
}

describe('requestContext', () => {
  beforeEach(() => metrics.reset());

  it('labels routes and metrics', async () => {
    const app = makeApp();
    app.get('/api/things', (_req, res) => res.json({ ok: true }));
    app.use(notFound);

    const res = await request(app).get('/api/things');
    expect(res.status).toBe(200);
    expect(res.headers['x-request-id']).toBeDefined();
    expect(metrics.render()).toContain('route="/api/things"');
  });

  it('falls back to /other for unlisted paths', async () => {
    const app = makeApp();
    app.get('/nope', (req, res) => res.json({ route: routeLabel(req) }));
    const res = await request(app).get('/nope');
    expect(res.body.route).toBe('/other');
  });

  it('logs warn and error responses when enabled', async () => {
    const warnSpy = jest.spyOn(logger, 'warn').mockImplementation(() => {});
    const errorSpy = jest.spyOn(logger, 'error').mockImplementation(() => {});

    const app = makeApp();
    app.get('/bad', (_req, res) => res.status(400).json({}));
    app.get('/boom', () => {
      throw new Error('kaboom');
    });
    app.use(errorHandler);

    await request(app).get('/bad');
    await request(app).get('/boom');

    expect(warnSpy).toHaveBeenCalled();
    expect(errorSpy).toHaveBeenCalled();

    warnSpy.mockRestore();
    errorSpy.mockRestore();
  });
});

describe('error handler mappings', () => {
  function appWith(error) {
    const app = express();
    app.use(requestContext);
    app.get('/fail', (_req, _res, next) => next(error));
    app.use(errorHandler);
    return app;
  }

  it('maps mongoose ValidationError', async () => {
    const err = new Error('validation failed');
    err.name = 'ValidationError';
    err.errors = { email: { message: 'Email invalid' } };
    const res = await request(appWith(err)).get('/fail');
    expect(res.status).toBe(400);
    expect(res.body.error.details).toEqual(['Email invalid']);
  });

  it('maps duplicate key errors', async () => {
    const res = await request(appWith(Object.assign(new Error('dupe'), { code: 11000 }))).get('/fail');
    expect(res.status).toBe(409);
  });

  it('maps CastError', async () => {
    const err = new Error('cast');
    err.name = 'CastError';
    const res = await request(appWith(err)).get('/fail');
    expect(res.status).toBe(400);
    expect(res.body.error.message).toBe('Malformed identifier');
  });

  it('maps oversized payloads', async () => {
    const err = Object.assign(new Error('too big'), { type: 'entity.too.large' });
    const res = await request(appWith(err)).get('/fail');
    expect(res.status).toBe(413);
  });

  it('maps JSON parse failures', async () => {
    const err = Object.assign(new Error('bad json'), { type: 'entity.parse.failed' });
    const res = await request(appWith(err)).get('/fail');
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('invalid_json');
  });

  it('delegates when headers are already sent', async () => {
    const app = express();
    app.use(requestContext);
    app.get('/partial', (_req, res, next) => {
      res.write('partial');
      next(Object.assign(new Error('late'), { status: 500 }));
    });
    app.use((err, _req, res, _next) => {
      res.end(`handled:${err.message}`);
    });
    const res = await request(app).get('/partial');
    expect(res.text).toContain('partial');
  });
});

describe('validate middleware', () => {
  it('rejects invalid bodies with details', async () => {
    const app = express();
    app.use(express.json());
    app.post('/v', validate(Joi.object({ a: Joi.number().required() })), (_req, res) =>
      res.json({ ok: true }),
    );
    app.use(errorHandler);

    const res = await request(app).post('/v').send({ a: 'nope' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('validation_error');
  });
});

describe('asyncHandler', () => {
  it('forwards thrown errors to the error handler', async () => {
    const app = express();
    app.get(
      '/async',
      asyncHandler(async () => {
        throw AppError.badRequest('nope', 'nope_code');
      }),
    );
    app.use(errorHandler);

    const res = await request(app).get('/async');
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('nope_code');
  });
});

describe('rate limiters (enabled)', () => {
  it('exposes limiter middleware instances', () => {
    for (const limiter of [apiLimiter, authLimiter, loginLimiter, passwordResetLimiter]) {
      expect(typeof limiter).toBe('function');
    }
  });

  it('rate-limits after the configured threshold', async () => {
    const app = express();
    app.use(requestContext);
    const { rateLimit } = require('express-rate-limit');
    app.use(
      rateLimit({
        windowMs: 60_000,
        limit: 1,
        handler: (_req, _res, next) =>
          next(AppError.tooMany('Too many requests, please try again later', 'rate_limited')),
      }),
    );
    app.get('/limited', (_req, res) => res.json({ ok: true }));
    app.use(errorHandler);

    await request(app).get('/limited');
    const second = await request(app).get('/limited');
    expect(second.status).toBe(429);
    expect(second.body.error.code).toBe('rate_limited');
  });
});

describe('csrf middleware', () => {
  it('lets safe methods through', () => {
    const next = jest.fn();
    csrfProtection({ method: 'GET', cookies: {}, get: () => undefined }, {}, next);
    expect(next).toHaveBeenCalledWith();
  });

  it('lets requests without a refresh cookie through', () => {
    const next = jest.fn();
    csrfProtection(
      { method: 'POST', cookies: {}, body: { refreshToken: 'r' }, get: () => undefined },
      {},
      next,
    );
    expect(next).toHaveBeenCalledWith();
  });

  it('requires a matching header when a refresh cookie is present, even with a body token', () => {
    const next = jest.fn();
    csrfProtection(
      { method: 'POST', cookies: { refresh_token: 'r' }, body: { refreshToken: 'r' }, get: () => undefined },
      {},
      next,
    );
    expect(next.mock.calls[0][0].code).toBe('csrf_failed');
  });

  it('rejects mismatched cookie/header tokens', () => {
    const next = jest.fn();
    csrfProtection(
      {
        method: 'POST',
        cookies: { refresh_token: 'r', csrf_token: 'a' },
        body: {},
        get: (name) => (name === 'x-csrf-token' ? 'b' : undefined),
      },
      {},
      next,
    );
    expect(next.mock.calls[0][0].code).toBe('csrf_failed');
  });
});
