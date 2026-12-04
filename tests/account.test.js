'use strict';

jest.mock('../src/services/mailer', () => ({
  send: jest.fn().mockResolvedValue({ skipped: true }),
  sendVerificationEmail: jest.fn().mockResolvedValue({ skipped: true }),
  sendPasswordResetEmail: jest.fn().mockResolvedValue({ skipped: true }),
}));

const request = require('supertest');
const { startMongo, stopMongo, clearDb } = require('./db');
const mailer = require('../src/services/mailer');
const { refreshToken, cookieHeader, csrfToken } = require('./client');

jest.setTimeout(120000);

let app;

beforeAll(async () => {
  await startMongo();
  app = require('../src/app');
});

afterAll(async () => {
  await stopMongo();
});

beforeEach(async () => {
  await clearDb();
  jest.clearAllMocks();
});

const PASSWORD = 'Str0ng-Passw0rd!';
const NEW_PASSWORD = 'Rotated-Passw0rd!';

async function register(email = 'flow@example.com') {
  return request(app).post('/api/auth/register').send({ email, password: PASSWORD });
}

describe('password reset flow', () => {
  it('issues a reset token that can be exchanged for a new password', async () => {
    await register('reset@example.com');

    const forgot = await request(app).post('/api/auth/forgot-password').send({ email: 'reset@example.com' });
    expect(forgot.status).toBe(202);
    expect(mailer.sendPasswordResetEmail).toHaveBeenCalledTimes(1);

    const token = mailer.sendPasswordResetEmail.mock.calls[0][1];
    const reset = await request(app).post('/api/auth/reset-password').send({ token, password: NEW_PASSWORD });
    expect(reset.status).toBe(200);

    const oldLogin = await request(app)
      .post('/api/auth/login')
      .send({ email: 'reset@example.com', password: PASSWORD });
    expect(oldLogin.status).toBe(401);

    const newLogin = await request(app)
      .post('/api/auth/login')
      .send({ email: 'reset@example.com', password: NEW_PASSWORD });
    expect(newLogin.status).toBe(200);
  });

  it('rejects an invalid reset token', async () => {
    const res = await request(app)
      .post('/api/auth/reset-password')
      .send({ token: 'x'.repeat(40), password: NEW_PASSWORD });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('invalid_reset_token');
  });

  it('rejects reuse of a consumed reset token', async () => {
    await register('reuse@example.com');
    await request(app).post('/api/auth/forgot-password').send({ email: 'reuse@example.com' });
    const token = mailer.sendPasswordResetEmail.mock.calls[0][1];

    await request(app).post('/api/auth/reset-password').send({ token, password: NEW_PASSWORD });
    const again = await request(app)
      .post('/api/auth/reset-password')
      .send({ token, password: 'Third-Passw0rd!' });
    expect(again.status).toBe(400);
  });

  it('revokes existing sessions after a reset', async () => {
    const reg = await register('revoke@example.com');
    const accessToken = reg.body.data.accessToken;

    await request(app).post('/api/auth/forgot-password').send({ email: 'revoke@example.com' });
    const token = mailer.sendPasswordResetEmail.mock.calls[0][1];
    await request(app).post('/api/auth/reset-password').send({ token, password: NEW_PASSWORD });

    const me = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${accessToken}`);
    expect(me.status).toBe(401);

    const reuseRefresh = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: refreshToken(reg) });
    expect(reuseRefresh.status).toBe(401);
  });
});

describe('session management endpoints', () => {
  it('lists sessions and revokes one by id', async () => {
    const reg = await register('sessions@example.com');
    const accessToken = reg.body.data.accessToken;

    await request(app).post('/api/auth/login').send({ email: 'sessions@example.com', password: PASSWORD });

    const list = await request(app).get('/api/auth/sessions').set('Authorization', `Bearer ${accessToken}`);
    expect(list.status).toBe(200);
    expect(list.body.data.sessions).toHaveLength(2);
    expect(list.body.data.sessions.some((s) => s.current)).toBe(true);

    const target = list.body.data.sessions.find((s) => !s.current);
    const revoke = await request(app)
      .delete(`/api/auth/sessions/${target.id}`)
      .set('Authorization', `Bearer ${accessToken}`);
    expect(revoke.status).toBe(204);

    const after = await request(app).get('/api/auth/sessions').set('Authorization', `Bearer ${accessToken}`);
    expect(after.body.data.sessions).toHaveLength(1);
  });

  it('cannot revoke another user session', async () => {
    const a = await register('a@example.com');
    const b = await register('b@example.com');

    const listB = await request(app)
      .get('/api/auth/sessions')
      .set('Authorization', `Bearer ${b.body.data.accessToken}`);
    const victimSession = listB.body.data.sessions[0].id;

    const attempt = await request(app)
      .delete(`/api/auth/sessions/${victimSession}`)
      .set('Authorization', `Bearer ${a.body.data.accessToken}`);
    expect(attempt.status).toBe(404);
  });

  it('logs out all devices', async () => {
    const first = await register('multi@example.com');
    const second = await request(app)
      .post('/api/auth/login')
      .send({ email: 'multi@example.com', password: PASSWORD });

    const out = await request(app)
      .post('/api/auth/logout')
      .send({ refreshToken: refreshToken(first), allDevices: true });
    expect(out.status).toBe(204);

    const me = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${second.body.data.accessToken}`);
    expect(me.status).toBe(401);
  });
});

describe('roles', () => {
  it('blocks non-admin from admin route', async () => {
    const reg = await register('plain@example.com');
    const res = await request(app)
      .get('/api/auth/admin/users')
      .set('Authorization', `Bearer ${reg.body.data.accessToken}`);
    expect(res.status).toBe(403);
  });
});

describe('account lockout details', () => {
  it('reports account_locked after the configured failures', async () => {
    await register('lock@example.com');
    for (let i = 0; i < 5; i += 1) {
      await request(app)
        .post('/api/auth/login')
        .send({ email: 'lock@example.com', password: 'Bad-Passw0rd!' });
    }
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: 'lock@example.com', password: PASSWORD });
    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('account_locked');
  });

  it('resets the failure counter after a successful login', async () => {
    await register('counter@example.com');
    for (let i = 0; i < 3; i += 1) {
      await request(app)
        .post('/api/auth/login')
        .send({ email: 'counter@example.com', password: 'Bad-Passw0rd!' });
    }
    const ok = await request(app)
      .post('/api/auth/login')
      .send({ email: 'counter@example.com', password: PASSWORD });
    expect(ok.status).toBe(200);

    for (let i = 0; i < 4; i += 1) {
      const res = await request(app)
        .post('/api/auth/login')
        .send({ email: 'counter@example.com', password: 'Bad-Passw0rd!' });
      expect(res.status).toBe(401);
    }
  });
});

describe('refresh edge cases', () => {
  it('requires a refresh token', async () => {
    const res = await request(app).post('/api/auth/refresh').send({});
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('missing_refresh_token');
  });

  it('accepts the refresh token from the httpOnly cookie with a CSRF token', async () => {
    const reg = await register('cookie@example.com');
    const res = await request(app)
      .post('/api/auth/refresh')
      .set('Cookie', cookieHeader(reg))
      .set('X-CSRF-Token', csrfToken(reg))
      .send({});
    expect(res.status).toBe(200);
    expect(res.body.data.accessToken).toBeDefined();
  });

  it('rejects cookie-based refresh without a CSRF token', async () => {
    const reg = await register('nocsrf@example.com');
    const res = await request(app).post('/api/auth/refresh').set('Cookie', cookieHeader(reg)).send({});
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('csrf_failed');
  });

  it('rejects a body token when the refresh cookie is also present but unsigned', async () => {
    const reg = await register('both@example.com');
    const res = await request(app)
      .post('/api/auth/refresh')
      .set('Cookie', cookieHeader(reg))
      .send({ refreshToken: refreshToken(reg) });
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('csrf_failed');
  });
});

describe('email verification', () => {
  it('is disabled by default in tests', async () => {
    const reg = await register('verify@example.com');
    expect(reg.body.data.verificationRequired).toBe(false);
    expect(mailer.sendVerificationEmail).not.toHaveBeenCalled();
  });

  it('rejects an unknown verification token', async () => {
    const res = await request(app)
      .post('/api/auth/verify-email')
      .send({ token: 'y'.repeat(40) });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('invalid_verification_token');
  });

  it('no longer exposes a GET verification endpoint', async () => {
    const res = await request(app)
      .get('/api/auth/verify-email')
      .query({ token: 'y'.repeat(40) });
    expect(res.status).toBe(404);
  });
});
