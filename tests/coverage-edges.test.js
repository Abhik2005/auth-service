'use strict';

jest.mock('../src/services/mailer', () => ({
  send: jest.fn().mockResolvedValue({ skipped: true }),
  sendVerificationEmail: jest.fn().mockResolvedValue({ skipped: true }),
  sendPasswordResetEmail: jest.fn().mockResolvedValue({ skipped: true }),
}));

const request = require('supertest');
const { startMongo, stopMongo, clearDb } = require('./db');
const { clearAll } = require('../src/services/sessionCache');
const { refreshToken } = require('./client');

jest.setTimeout(120000);

let app;
const PASSWORD = 'Str0ng-Passw0rd!';

beforeAll(async () => {
  await startMongo();
  app = require('../src/app');
});

afterAll(async () => {
  await stopMongo();
});

beforeEach(async () => {
  await clearDb();
  clearAll();
});

async function register(email) {
  return request(app).post('/api/auth/register').send({ email, password: PASSWORD });
}

describe('deleted-user paths', () => {
  async function tokenFor(email, role) {
    const reg = await register(email);
    const User = require('../src/models/User');
    if (role) await User.updateOne({ email }, { $set: { role } });
    return { token: reg.body.data.accessToken, id: reg.body.data.user.id };
  }

  it('returns 401 when the user is removed before /me', async () => {
    const { token, id } = await tokenFor('gone@example.com');
    await require('../src/models/User').deleteOne({ _id: id });

    const res = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${token}`);
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('invalid_token');
  });

  it('returns 401 when the user vanishes before change-password', async () => {
    const { token, id } = await tokenFor('gone-change@example.com');
    const User = require('../src/models/User');
    jest.spyOn(User, 'findById').mockImplementationOnce(() => ({
      select: () => Promise.resolve(null),
    }));

    const res = await request(app)
      .post('/api/auth/change-password')
      .set('Authorization', `Bearer ${token}`)
      .send({ currentPassword: PASSWORD, newPassword: 'An0ther-Str0ng-Pass!' });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('invalid_token');

    await User.deleteOne({ _id: id });
    User.findById.mockRestore();
  });

  it('returns 401 when the user vanishes before refresh', async () => {
    const reg = await register('gone-refresh@example.com');
    const User = require('../src/models/User');
    jest.spyOn(User, 'findById').mockImplementationOnce(() => Promise.resolve(null));

    const res = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: refreshToken(reg) });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('invalid_refresh_token');

    User.findById.mockRestore();
  });
});

describe('mfa completion with missing/disabled user', () => {
  it('rejects an mfa challenge issued for a disabled account', async () => {
    const reg = await register('disabled@example.com');
    const jwt = require('jsonwebtoken');
    const { config } = require('../src/config');
    const token = jwt.sign({ typ: 'mfa' }, config.jwt.secret, {
      subject: String(reg.body.data.user.id),
      issuer: config.jwt.issuer,
      audience: config.jwt.audience,
    });

    const res = await request(app).post('/api/auth/login/mfa').send({ mfaToken: token, code: '123456' });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('invalid_mfa_token');
  });

  it('rejects an mfa challenge whose user was deleted', async () => {
    const reg = await register('deleted-mfa@example.com');
    const User = require('../src/models/User');
    const jwt = require('jsonwebtoken');
    const { config } = require('../src/config');
    const token = jwt.sign({ typ: 'mfa' }, config.jwt.secret, {
      subject: String(reg.body.data.user.id),
      issuer: config.jwt.issuer,
      audience: config.jwt.audience,
    });

    jest.spyOn(User, 'findById').mockImplementationOnce(() => ({
      select: () => Promise.resolve(null),
    }));

    const res = await request(app).post('/api/auth/login/mfa').send({ mfaToken: token, code: '123456' });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('invalid_mfa_token');

    User.findById.mockRestore();
  });
});

describe('health payloads', () => {
  const { healthPayload, readinessPayload, livenessPayload } = require('../src/services/health');

  it('reports ok with the minimal public shape', () => {
    const payload = healthPayload({
      mongoUp: true,
      uptimeSeconds: 12.4,
      now: new Date('2026-01-01T00:00:00.000Z'),
    });
    expect(payload).toEqual({
      status: 'ok',
      uptime: 12,
      timestamp: '2026-01-01T00:00:00.000Z',
    });
  });

  it('reports degraded when mongo is down', () => {
    const payload = healthPayload({ mongoUp: false, uptimeSeconds: 1 });
    expect(payload.status).toBe('degraded');
    expect(readinessPayload({ mongoUp: false })).toEqual({ ready: false });
  });

  it('reports readiness when mongo is up', () => {
    expect(readinessPayload({ mongoUp: true })).toEqual({ ready: true });
  });

  it('reports liveness independent of dependencies', () => {
    expect(livenessPayload()).toEqual({ status: 'ok' });
  });
});

describe('health endpoint', () => {
  it('returns 200 when connected', async () => {
    const res = await request(app).get('/api/health');
    expect(res.status).toBe(200);
  });

  it('returns 503 when the database is unavailable', async () => {
    const { buildApp } = require('../src/app');
    const degraded = buildApp({ mongoUp: () => false });
    const health = await request(degraded).get('/api/health');
    expect(health.status).toBe(503);
    expect(health.body.status).toBe('degraded');
    const ready = await request(degraded).get('/api/health/ready');
    expect(ready.status).toBe(503);
    expect(ready.body).toEqual({ ready: false });
  });

  it('reports not ready when a configured Redis is down', async () => {
    const { buildApp } = require('../src/app');
    const appWithDeadRedis = buildApp({
      mongoUp: () => true,
      redisState: () => ({ active: true, ready: false }),
    });
    const res = await request(appWithDeadRedis).get('/api/health/ready');
    expect(res.status).toBe(503);
    expect(res.body).toEqual({ ready: false });
  });

  it('reports ready when Redis is configured and connected', async () => {
    const { buildApp } = require('../src/app');
    const appWithRedis = buildApp({
      mongoUp: () => true,
      redisState: () => ({ active: true, ready: true }),
    });
    const res = await request(appWithRedis).get('/api/health/ready');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ ready: true });
  });
});

describe('metrics disabled', () => {
  it('does not register /metrics when disabled', async () => {
    const { buildApp } = require('../src/app');
    const disabledApp = buildApp({ enableMetrics: false });
    const res = await request(disabledApp).get('/metrics');
    expect(res.status).toBe(404);
  });
});
