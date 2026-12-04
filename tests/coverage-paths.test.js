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

async function register(email = 'paths@example.com', password = PASSWORD) {
  return request(app).post('/api/auth/register').send({ email, password });
}

describe('CORS allow-list', () => {
  const { buildOriginValidator } = require('../src/middleware/cors');

  it('rejects a disallowed origin in production', (done) => {
    const validate = buildOriginValidator({ isProduction: true, corsOrigins: ['https://app.example'] });
    validate('https://evil.example', (err) => {
      expect(err).toBeInstanceOf(Error);
      expect(err.status).toBe(403);
      expect(err.code).toBe('cors_rejected');
      done();
    });
  });

  it('allows listed origins and requests without an origin', (done) => {
    const validate = buildOriginValidator({ isProduction: true, corsOrigins: ['https://app.example'] });
    validate('https://app.example', (err, ok) => {
      expect(err).toBeNull();
      expect(ok).toBe(true);
      validate(undefined, (err2, ok2) => {
        expect(err2).toBeNull();
        expect(ok2).toBe(true);
        done();
      });
    });
  });

  it('normalizes case and trailing slashes in the allow-list', (done) => {
    const validate = buildOriginValidator({ isProduction: true, corsOrigins: ['https://app.example/'] });
    validate('HTTPS://App.Example', (err, ok) => {
      expect(err).toBeNull();
      expect(ok).toBe(true);
      done();
    });
  });

  it('rejects the opaque null origin', (done) => {
    const validate = buildOriginValidator({ isProduction: true, corsOrigins: ['https://app.example'] });
    validate('null', (err) => {
      expect(err).toBeInstanceOf(Error);
      expect(err.code).toBe('cors_rejected');
      done();
    });
  });

  it('allows any origin in development when nothing is configured', (done) => {
    const validate = buildOriginValidator({ isProduction: false, corsOrigins: [] });
    validate('https://anything.example', (err, ok) => {
      expect(err).toBeNull();
      expect(ok).toBe(true);
      done();
    });
  });
});

describe('readiness probe', () => {
  it('reports ready when mongo is connected', async () => {
    const res = await request(app).get('/api/health/ready');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ ready: true });
  });
});

describe('admin route', () => {
  it('allows an admin user to list users', async () => {
    const reg = await register('admin@example.com');
    const User = require('../src/models/User');
    await User.updateOne({ email: 'admin@example.com' }, { $set: { role: 'admin' } });

    const res = await request(app)
      .get('/api/auth/admin/users')
      .set('Authorization', `Bearer ${reg.body.data.accessToken}`);
    expect(res.status).toBe(200);
    expect(res.body.data.users).toHaveLength(1);
    expect(res.body.data.users[0].email).toBe('admin@example.com');
    expect(res.body.data.pagination.total).toBe(1);
  });
});

describe('registration race and duplicate handling', () => {
  it('returns 409 when the unique index rejects a concurrent create', async () => {
    const User = require('../src/models/User');
    const spy = jest.spyOn(User, 'exists').mockResolvedValueOnce(false);
    jest.spyOn(User, 'create').mockRejectedValueOnce(Object.assign(new Error('dupe'), { code: 11000 }));

    const res = await register('race@example.com');
    expect(res.status).toBe(409);
    expect(res.body.error.code).toBe('email_unavailable');

    spy.mockRestore();
    User.create.mockRestore();
  });

  it('propagates unexpected persistence errors as 500', async () => {
    const User = require('../src/models/User');
    jest.spyOn(User, 'exists').mockResolvedValueOnce(false);
    jest.spyOn(User, 'create').mockRejectedValueOnce(new Error('disk on fire'));

    const res = await register('boom@example.com');
    expect(res.status).toBe(500);
    expect(res.body.error.code).toBe('internal_error');

    User.exists.mockRestore();
    User.create.mockRestore();
  });
});

describe('breached password rejection', () => {
  afterEach(() => jest.restoreAllMocks());

  it('blocks registration with a breached password', async () => {
    const breachCheck = require('../src/services/breachCheck');
    jest.spyOn(breachCheck, 'isBreached').mockResolvedValueOnce(true);

    const res = await register('breached@example.com');
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('password_breached');
  });

  it('blocks a breached password on reset', async () => {
    await register('resetbreach@example.com');
    const mailer = require('../src/services/mailer');
    await request(app).post('/api/auth/forgot-password').send({ email: 'resetbreach@example.com' });
    const token = mailer.sendPasswordResetEmail.mock.calls[0][1];

    const breachCheck = require('../src/services/breachCheck');
    jest.spyOn(breachCheck, 'isBreached').mockResolvedValueOnce(true);

    const res = await request(app)
      .post('/api/auth/reset-password')
      .send({ token, password: 'An0ther-Str0ng-Pass!' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('password_breached');
  });

  it('blocks a breached password on change', async () => {
    const reg = await register('changebreach@example.com');
    const breachCheck = require('../src/services/breachCheck');
    jest.spyOn(breachCheck, 'isBreached').mockResolvedValueOnce(true);

    const res = await request(app)
      .post('/api/auth/change-password')
      .set('Authorization', `Bearer ${reg.body.data.accessToken}`)
      .send({ currentPassword: PASSWORD, newPassword: 'An0ther-Str0ng-Pass!' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('password_breached');
  });
});

describe('verification resend for an unverified account', () => {
  const OLD = process.env.REQUIRE_EMAIL_VERIFICATION;

  beforeEach(() => {
    process.env.REQUIRE_EMAIL_VERIFICATION = 'true';
  });

  afterEach(() => {
    process.env.REQUIRE_EMAIL_VERIFICATION = OLD;
  });

  it('rotates the verification token on resend', async () => {
    const mailer = require('../src/services/mailer');
    await register('rotate@example.com');
    const first = mailer.sendVerificationEmail.mock.calls[0][1];

    await request(app).post('/api/auth/resend-verification').send({ email: 'rotate@example.com' });
    const second = mailer.sendVerificationEmail.mock.calls[1][1];
    expect(second).not.toBe(first);

    const stale = await request(app).post('/api/auth/verify-email').send({ token: first });
    expect(stale.status).toBe(400);

    const fresh = await request(app).post('/api/auth/verify-email').send({ token: second });
    expect(fresh.status).toBe(200);
  });

  it('silently ignores resend for an already verified account', async () => {
    const mailer = require('../src/services/mailer');
    await register('verified@example.com');
    const token = mailer.sendVerificationEmail.mock.calls[0][1];
    await request(app).post('/api/auth/verify-email').send({ token });

    const callsBefore = mailer.sendVerificationEmail.mock.calls.length;
    const res = await request(app)
      .post('/api/auth/resend-verification')
      .send({ email: 'verified@example.com' });
    expect(res.status).toBe(202);
    expect(mailer.sendVerificationEmail.mock.calls.length).toBe(callsBefore);
  });

  it('silently ignores resend for an unknown account', async () => {
    const res = await request(app)
      .post('/api/auth/resend-verification')
      .send({ email: 'nobody@example.com' });
    expect(res.status).toBe(202);
  });
});

describe('MFA error paths', () => {
  async function enableMfa(email) {
    const reg = await register(email);
    const token = reg.body.data.accessToken;
    const { totp } = require('../src/utils/totp');
    const setup = await request(app)
      .post('/api/auth/mfa/setup')
      .set('Authorization', `Bearer ${token}`)
      .send({ password: PASSWORD });
    await request(app)
      .post('/api/auth/mfa/confirm')
      .set('Authorization', `Bearer ${token}`)
      .send({ code: totp(setup.body.data.secret) });
    return { accessToken: token, secret: setup.body.data.secret };
  }

  it('rejects an invalid mfa challenge token', async () => {
    const res = await request(app)
      .post('/api/auth/login/mfa')
      .send({ mfaToken: 'not-a-token', code: '123456' });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('invalid_mfa_token');
  });

  it('rejects an mfa challenge for a user without mfa enabled', async () => {
    const reg = await register('nomfa@example.com');
    const { config } = require('../src/config');
    const jwt = require('jsonwebtoken');
    const userId = reg.body.data.user.id;
    const token = jwt.sign({ typ: 'mfa' }, config.jwt.secret, {
      subject: userId,
      issuer: config.jwt.issuer,
      audience: config.jwt.audience,
    });

    const res = await request(app).post('/api/auth/login/mfa').send({ mfaToken: token, code: '123456' });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('invalid_mfa_token');
  });

  it('rejects enabling MFA twice', async () => {
    const { accessToken } = await enableMfa('twice@example.com');
    const res = await request(app)
      .post('/api/auth/mfa/setup')
      .set('Authorization', `Bearer ${accessToken}`)
      .send({ password: PASSWORD });
    expect(res.status).toBe(409);
    expect(res.body.error.code).toBe('mfa_already_enabled');
  });

  it('rejects confirming enrollment with a bad code', async () => {
    const reg = await register('badconfirm@example.com');
    const token = reg.body.data.accessToken;
    await request(app)
      .post('/api/auth/mfa/setup')
      .set('Authorization', `Bearer ${token}`)
      .send({ password: PASSWORD });

    const res = await request(app)
      .post('/api/auth/mfa/confirm')
      .set('Authorization', `Bearer ${token}`)
      .send({ code: '000000' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('invalid_mfa_code');
  });

  it('rejects confirming enrollment without a pending secret', async () => {
    const reg = await register('nopending@example.com');
    const res = await request(app)
      .post('/api/auth/mfa/confirm')
      .set('Authorization', `Bearer ${reg.body.data.accessToken}`)
      .send({ code: '123456' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('mfa_enrollment_missing');
  });

  it('rejects disabling MFA when it is not enabled', async () => {
    const reg = await register('disablenone@example.com');
    const res = await request(app)
      .post('/api/auth/mfa/disable')
      .set('Authorization', `Bearer ${reg.body.data.accessToken}`)
      .send({ password: PASSWORD, code: '123456' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('mfa_not_enabled');
  });

  it('rejects disabling MFA with the wrong password', async () => {
    const { accessToken } = await enableMfa('wrongpass@example.com');
    const res = await request(app)
      .post('/api/auth/mfa/disable')
      .set('Authorization', `Bearer ${accessToken}`)
      .send({ password: 'Wrong-Passw0rd!', code: '123456' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('invalid_password');
  });

  it('rejects disabling MFA with a bad code', async () => {
    const { accessToken } = await enableMfa('wrongcode@example.com');
    const res = await request(app)
      .post('/api/auth/mfa/disable')
      .set('Authorization', `Bearer ${accessToken}`)
      .send({ password: PASSWORD, code: '000000' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('invalid_mfa_code');
  });
});

describe('logout variants', () => {
  it('logs out all devices using only the refresh token', async () => {
    const first = await register('logoutall@example.com');
    const second = await request(app)
      .post('/api/auth/login')
      .send({ email: 'logoutall@example.com', password: PASSWORD });

    const out = await request(app)
      .post('/api/auth/logout')
      .send({ refreshToken: refreshToken(first), allDevices: true });
    expect(out.status).toBe(204);

    const me = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${second.body.data.accessToken}`);
    expect(me.status).toBe(401);
  });

  it('is idempotent when no refresh token is supplied', async () => {
    const res = await request(app).post('/api/auth/logout').send({});
    expect(res.status).toBe(204);
  });

  it('ignores an unknown refresh token', async () => {
    const res = await request(app)
      .post('/api/auth/logout')
      .send({ refreshToken: 'x'.repeat(64) });
    expect(res.status).toBe(204);
  });
});

describe('change password wrong current password', () => {
  it('returns 400', async () => {
    const reg = await register('wrongcurrent@example.com');
    const res = await request(app)
      .post('/api/auth/change-password')
      .set('Authorization', `Bearer ${reg.body.data.accessToken}`)
      .send({ currentPassword: 'Wrong-Passw0rd!', newPassword: 'An0ther-Str0ng-Pass!' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('invalid_password');
  });
});

describe('expired refresh token', () => {
  it('rejects and revokes an expired session', async () => {
    const reg = await register('expired@example.com');
    const Session = require('../src/models/Session');
    await Session.updateMany({}, { $set: { expiresAt: new Date(Date.now() - 1000) } });

    const res = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: refreshToken(reg) });
    expect(res.status).toBe(401);

    const active = await Session.countDocuments({ revokedAt: null });
    expect(active).toBe(0);
  });

  it('rejects a session past its absolute lifetime', async () => {
    const reg = await register('absolute@example.com');
    const Session = require('../src/models/Session');
    await Session.updateMany({}, { $set: { absoluteExpiresAt: new Date(Date.now() - 1000) } });

    const res = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: refreshToken(reg) });
    expect(res.status).toBe(401);
  });
});
