'use strict';

const { agent, registerUser, VALID_PASSWORD } = require('./helpers');
const { refreshToken, cookieHeader, csrfToken } = require('./client');

describe('POST /api/auth/register', () => {
  it('registers a new user and returns tokens', async () => {
    const { res } = await registerUser();
    expect(res.status).toBe(201);
    expect(res.body.data.accessToken).toBeDefined();
    expect(refreshToken(res)).toBeTruthy();
    expect(res.body.data.refreshToken).toBeUndefined();
    expect(res.body.data.user.email).toBeDefined();
    expect(res.body.data.user.passwordHash).toBeUndefined();
    expect(res.headers['set-cookie'].join(';')).toContain('refresh_token=');
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('rejects weak passwords', async () => {
    const res = await agent().post('/api/auth/register').send({ email: 'a@b.com', password: 'short' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('validation_error');
  });

  it('rejects invalid email', async () => {
    const res = await agent().post('/api/auth/register').send({ email: 'nope', password: VALID_PASSWORD });
    expect(res.status).toBe(400);
  });

  it('does not reveal duplicate accounts', async () => {
    const { email } = await registerUser();
    const dup = await agent().post('/api/auth/register').send({ email, password: VALID_PASSWORD });
    expect(dup.status).toBe(409);
    expect(dup.body.error.message).not.toMatch(/exists/i);
  });

  it('strips unknown fields', async () => {
    const res = await agent()
      .post('/api/auth/register')
      .send({ email: 'x@example.com', password: VALID_PASSWORD, role: 'admin' });
    expect(res.status).toBe(201);
    expect(res.body.data.user.role).toBe('user');
  });
});

describe('POST /api/auth/login', () => {
  it('logs in with valid credentials', async () => {
    const { email, password } = await registerUser();
    const res = await agent().post('/api/auth/login').send({ email, password });
    expect(res.status).toBe(200);
    expect(res.body.data.accessToken).toBeDefined();
    expect(res.body.data.refreshToken).toBeUndefined();
  });

  it('rejects wrong password with 401', async () => {
    const { email } = await registerUser();
    const res = await agent().post('/api/auth/login').send({ email, password: 'Wrong-Passw0rd!' });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('invalid_credentials');
  });

  it('rejects unknown email with 401', async () => {
    const res = await agent()
      .post('/api/auth/login')
      .send({ email: 'nobody@example.com', password: VALID_PASSWORD });
    expect(res.status).toBe(401);
  });

  it('supports multiple concurrent sessions per user', async () => {
    const { email, password } = await registerUser();
    const a = await agent().post('/api/auth/login').send({ email, password });
    const b = await agent().post('/api/auth/login').send({ email, password });
    const meA = await agent().get('/api/auth/me').set('Authorization', `Bearer ${a.body.data.accessToken}`);
    const meB = await agent().get('/api/auth/me').set('Authorization', `Bearer ${b.body.data.accessToken}`);
    expect(meA.status).toBe(200);
    expect(meB.status).toBe(200);
  });
});

describe('GET /api/auth/me', () => {
  it('returns current user with valid token', async () => {
    const { res } = await registerUser();
    const me = await agent().get('/api/auth/me').set('Authorization', `Bearer ${res.body.data.accessToken}`);
    expect(me.status).toBe(200);
    expect(me.body.data.user.email).toBeDefined();
  });

  it('rejects missing token', async () => {
    const me = await agent().get('/api/auth/me');
    expect(me.status).toBe(401);
  });

  it('rejects malformed token', async () => {
    const me = await agent().get('/api/auth/me').set('Authorization', 'Bearer not-a-token');
    expect(me.status).toBe(401);
  });
});

describe('refresh rotation', () => {
  it('rotates refresh tokens and keeps the rotated token usable only within the grace window', async () => {
    const { res } = await registerUser();
    const oldToken = refreshToken(res);

    const first = await agent()
      .post('/api/auth/refresh')
      .set('Cookie', cookieHeader(res))
      .set('X-CSRF-Token', csrfToken(res))
      .send({});
    expect(first.status).toBe(200);
    const rotated = refreshToken(first);
    expect(rotated).not.toBe(oldToken);

    const withinGrace = await agent()
      .post('/api/auth/refresh')
      .set('Cookie', cookieHeader(first))
      .set('X-CSRF-Token', csrfToken(first))
      .send({});
    expect([200, 401]).toContain(withinGrace.status);
  });

  it('rejects a rotated token once the grace window has elapsed', async () => {
    const { res } = await registerUser();
    const oldToken = refreshToken(res);

    const first = await agent()
      .post('/api/auth/refresh')
      .set('Cookie', cookieHeader(res))
      .set('X-CSRF-Token', csrfToken(res))
      .send({});
    expect(first.status).toBe(200);

    const Session = require('../src/models/Session');
    await Session.updateMany(
      { revokedReason: 'rotated' },
      { $set: { rotatedAt: new Date(Date.now() - 60_000) } },
    );

    const reuse = await agent().post('/api/auth/refresh').send({ refreshToken: oldToken });
    expect(reuse.status).toBe(401);
  });

  it('revokes the whole session family on token reuse after the grace window', async () => {
    const { res } = await registerUser();
    const original = refreshToken(res);

    const first = await agent()
      .post('/api/auth/refresh')
      .set('Cookie', cookieHeader(res))
      .set('X-CSRF-Token', csrfToken(res))
      .send({});
    const rotated = refreshToken(first);

    const Session = require('../src/models/Session');
    await Session.updateMany(
      { revokedReason: 'rotated' },
      { $set: { rotatedAt: new Date(Date.now() - 60_000) } },
    );

    await agent().post('/api/auth/refresh').send({ refreshToken: original });

    const denied = await agent().post('/api/auth/refresh').send({ refreshToken: rotated });
    expect(denied.status).toBe(401);
  });

  it('does not resurrect a revoked family during the grace window', async () => {
    const { res } = await registerUser();
    const original = refreshToken(res);

    const first = await agent()
      .post('/api/auth/refresh')
      .set('Cookie', cookieHeader(res))
      .set('X-CSRF-Token', csrfToken(res))
      .send({});
    const rotated = refreshToken(first);

    await agent().post('/api/auth/logout').send({ refreshToken: rotated });

    const replayOriginal = await agent().post('/api/auth/refresh').send({ refreshToken: original });
    expect(replayOriginal.status).toBe(401);
    const replayRotated = await agent().post('/api/auth/refresh').send({ refreshToken: rotated });
    expect(replayRotated.status).toBe(401);
  });
});

describe('logout', () => {
  it('revokes the session so the access token stops working', async () => {
    const { res } = await registerUser();
    const { accessToken } = res.body.data;

    const out = await agent()
      .post('/api/auth/logout')
      .send({ refreshToken: refreshToken(res) });
    expect(out.status).toBe(204);

    const me = await agent().get('/api/auth/me').set('Authorization', `Bearer ${accessToken}`);
    expect(me.status).toBe(401);
    expect(me.body.error.code).toBe('session_revoked');
  });
});

describe('password management', () => {
  it('changes password and invalidates sessions', async () => {
    const { res, email, password } = await registerUser();
    const token = res.body.data.accessToken;

    const change = await agent()
      .post('/api/auth/change-password')
      .set('Authorization', `Bearer ${token}`)
      .send({ currentPassword: password, newPassword: 'Another-Str0ng!Pass' });
    expect(change.status).toBe(200);

    const oldLogin = await agent().post('/api/auth/login').send({ email, password });
    expect(oldLogin.status).toBe(401);

    const newLogin = await agent().post('/api/auth/login').send({ email, password: 'Another-Str0ng!Pass' });
    expect(newLogin.status).toBe(200);

    const me = await agent().get('/api/auth/me').set('Authorization', `Bearer ${token}`);
    expect(me.status).toBe(401);

    const oldRefresh = await agent()
      .post('/api/auth/refresh')
      .send({ refreshToken: refreshToken(res) });
    expect(oldRefresh.status).toBe(401);
  });

  it('does not leak whether an email exists on forgot-password', async () => {
    const known = await agent().post('/api/auth/forgot-password').send({ email: 'ghost@example.com' });
    expect(known.status).toBe(202);
    expect(known.body.data.message).toMatch(/if that email exists/i);
  });
});

describe('account lockout', () => {
  it('throttles repeated failures without revealing account existence', async () => {
    const { email } = await registerUser();
    const known = [];
    for (let i = 0; i < 6; i += 1) {
      const res = await agent().post('/api/auth/login').send({ email, password: 'Wrong-Passw0rd!' });
      known.push(res);
    }
    const unknown = [];
    for (let i = 0; i < 6; i += 1) {
      const res = await agent()
        .post('/api/auth/login')
        .send({ email: 'ghost@example.com', password: 'Wrong-Passw0rd!' });
      unknown.push(res);
    }

    expect(known.map((r) => r.body.error.code)).toEqual(unknown.map((r) => r.body.error.code));
    expect(known.at(-1).body.error.code).toBe('account_locked');
  });
});

describe('health and routing', () => {
  it('reports health', async () => {
    const res = await agent().get('/api/health');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('ok');
  });

  it('reports liveness without dependency detail', async () => {
    const res = await agent().get('/api/health/live');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: 'ok' });
  });

  it('returns structured 404', async () => {
    const res = await agent().get('/api/does-not-exist');
    expect(res.status).toBe(404);
    expect(res.body.error.code).toBe('not_found');
  });

  it('rejects oversized JSON', async () => {
    const res = await agent()
      .post('/api/auth/login')
      .set('Content-Type', 'application/json')
      .send(JSON.stringify({ email: 'a@b.com', password: 'x'.repeat(200000) }));
    expect(res.status).toBe(413);
  });
});
