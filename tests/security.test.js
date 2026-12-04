'use strict';

jest.mock('../src/services/mailer', () => ({
  send: jest.fn().mockResolvedValue({ skipped: true }),
  sendVerificationEmail: jest.fn().mockResolvedValue({ skipped: true }),
  sendPasswordResetEmail: jest.fn().mockResolvedValue({ skipped: true }),
}));

const request = require('supertest');
const { startMongo, stopMongo, clearDb } = require('./db');
const mailer = require('../src/services/mailer');
const { totp } = require('../src/utils/totp');
const { clearAll } = require('../src/services/sessionCache');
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
  clearAll();
  require('../src/services/loginThrottle').clearAll();
  jest.clearAllMocks();
});

const PASSWORD = 'Str0ng-Passw0rd!';

async function register(email) {
  return request(app).post('/api/auth/register').send({ email, password: PASSWORD });
}

async function enableMfaAccount(email) {
  const reg = await register(email);
  const token = reg.body.data.accessToken;

  const setup = await request(app)
    .post('/api/auth/mfa/setup')
    .set('Authorization', `Bearer ${token}`)
    .send({ password: PASSWORD });
  expect(setup.status).toBe(200);
  const { secret } = setup.body.data;

  const confirm = await request(app)
    .post('/api/auth/mfa/confirm')
    .set('Authorization', `Bearer ${token}`)
    .send({ code: totp(secret) });
  expect(confirm.status).toBe(200);

  return { accessToken: token, secret, backupCodes: confirm.body.data.backupCodes };
}

describe('email verification enforcement', () => {
  const OLD = process.env.REQUIRE_EMAIL_VERIFICATION;

  beforeEach(() => {
    process.env.REQUIRE_EMAIL_VERIFICATION = 'true';
  });

  afterEach(() => {
    process.env.REQUIRE_EMAIL_VERIFICATION = OLD;
  });

  it('does not issue tokens at registration', async () => {
    const res = await register('verify-on@example.com');
    expect(res.status).toBe(201);
    expect(res.body.data.accessToken).toBeUndefined();
    expect(res.body.data.refreshToken).toBeUndefined();
    expect(res.body.data.verificationRequired).toBe(true);
    expect(mailer.sendVerificationEmail).toHaveBeenCalledTimes(1);
  });

  it('emails a link to a client route rather than the API', async () => {
    await register('link@example.com');
    const text = mailer.sendVerificationEmail.mock.calls[0][0];
    expect(text).toBe('link@example.com');

    const mailerSource = require('fs').readFileSync(require.resolve('../src/services/mailer'), 'utf8');
    expect(mailerSource).toContain("appLink('/verify-email', token)");
    expect(mailerSource).not.toContain('/api/auth/verify-email?token=');
  });

  it('blocks login until the email is verified', async () => {
    await register('blocked@example.com');
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: 'blocked@example.com', password: PASSWORD });
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('email_not_verified');
  });

  it('unlocks login after consuming the verification token', async () => {
    await register('unlock@example.com');
    const token = mailer.sendVerificationEmail.mock.calls[0][1];

    const verify = await request(app).post('/api/auth/verify-email').send({ token });
    expect(verify.status).toBe(200);

    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'unlock@example.com', password: PASSWORD });
    expect(login.status).toBe(200);
    expect(login.body.data.accessToken).toBeDefined();
  });

  it('rejects a reused verification token', async () => {
    await register('reuse-verify@example.com');
    const token = mailer.sendVerificationEmail.mock.calls[0][1];
    await request(app).post('/api/auth/verify-email').send({ token });

    const again = await request(app).post('/api/auth/verify-email').send({ token });
    expect(again.status).toBe(400);
  });

  it('resends verification links', async () => {
    await register('resend@example.com');
    const res = await request(app)
      .post('/api/auth/resend-verification')
      .send({ email: 'resend@example.com' });
    expect(res.status).toBe(202);
    expect(mailer.sendVerificationEmail).toHaveBeenCalledTimes(2);
  });
});

describe('MFA (TOTP)', () => {
  async function enableMfa(email) {
    return enableMfaAccount(email);
  }

  it('requires the password to start enrollment', async () => {
    const reg = await register('setupnopass@example.com');
    const res = await request(app)
      .post('/api/auth/mfa/setup')
      .set('Authorization', `Bearer ${reg.body.data.accessToken}`)
      .send({});
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('validation_error');

    const wrong = await request(app)
      .post('/api/auth/mfa/setup')
      .set('Authorization', `Bearer ${reg.body.data.accessToken}`)
      .send({ password: 'Wrong-Passw0rd!' });
    expect(wrong.status).toBe(400);
    expect(wrong.body.error.code).toBe('invalid_password');
  });

  it('enrolls, then requires a code at login', async () => {
    const { secret } = await enableMfa('mfa@example.com');

    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'mfa@example.com', password: PASSWORD });
    expect(login.status).toBe(200);
    expect(login.body.data.mfaRequired).toBe(true);
    expect(login.body.data.mfaToken).toBeDefined();
    expect(login.body.data.accessToken).toBeUndefined();

    const done = await request(app)
      .post('/api/auth/login/mfa')
      .send({ mfaToken: login.body.data.mfaToken, code: totp(secret) });
    expect(done.status).toBe(200);
    expect(done.body.data.accessToken).toBeDefined();
  });

  it('does not allow the challenge token to be reused', async () => {
    const { secret } = await enableMfa('mfasingle@example.com');
    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'mfasingle@example.com', password: PASSWORD });
    const mfaToken = login.body.data.mfaToken;

    const first = await request(app)
      .post('/api/auth/login/mfa')
      .send({ mfaToken, code: totp(secret) });
    expect(first.status).toBe(200);

    const replay = await request(app)
      .post('/api/auth/login/mfa')
      .send({ mfaToken, code: totp(secret) });
    expect(replay.status).toBe(401);
    expect(replay.body.error.code).toBe('invalid_mfa_token');
  });

  it('throttles repeated bad MFA codes', async () => {
    await enableMfa('mfabrute@example.com');
    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'mfabrute@example.com', password: PASSWORD });
    const mfaToken = login.body.data.mfaToken;

    for (let i = 0; i < 5; i += 1) {
      const res = await request(app).post('/api/auth/login/mfa').send({ mfaToken, code: '000000' });
      expect(res.status).toBe(401);
    }
    const locked = await request(app).post('/api/auth/login/mfa').send({ mfaToken, code: '000000' });
    expect(locked.status).toBe(429);
    expect(locked.body.error.code).toBe('account_locked');
  });

  it('rejects a wrong TOTP code', async () => {
    await enableMfa('mfabad@example.com');
    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'mfabad@example.com', password: PASSWORD });

    const done = await request(app)
      .post('/api/auth/login/mfa')
      .send({ mfaToken: login.body.data.mfaToken, code: '000000' });
    expect(done.status).toBe(401);
    expect(done.body.error.code).toBe('invalid_mfa_code');
  });

  it('accepts a single-use backup code', async () => {
    const { secret, backupCodes } = await enableMfa('backup@example.com');
    expect(backupCodes).toHaveLength(10);

    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'backup@example.com', password: PASSWORD });

    const used = await request(app)
      .post('/api/auth/login/mfa')
      .send({ mfaToken: login.body.data.mfaToken, code: backupCodes[0] });
    expect(used.status).toBe(200);

    const replay = await request(app)
      .post('/api/auth/login')
      .send({ email: 'backup@example.com', password: PASSWORD });
    const reuse = await request(app)
      .post('/api/auth/login/mfa')
      .send({ mfaToken: replay.body.data.mfaToken, code: backupCodes[0] });
    expect(reuse.status).toBe(401);

    const totpStillWorks = await request(app)
      .post('/api/auth/login/mfa')
      .send({ mfaToken: replay.body.data.mfaToken, code: totp(secret) });
    expect(totpStillWorks.status).toBe(200);
  });

  it('disables MFA with password plus code', async () => {
    const { accessToken, secret } = await enableMfa('disable@example.com');

    const res = await request(app)
      .post('/api/auth/mfa/disable')
      .set('Authorization', `Bearer ${accessToken}`)
      .send({ password: PASSWORD, code: totp(secret) });
    expect(res.status).toBe(200);

    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'disable@example.com', password: PASSWORD });
    expect(login.status).toBe(200);
    expect(login.body.data.mfaRequired).toBeUndefined();
    expect(login.body.data.accessToken).toBeDefined();
  });

  it('revokes other sessions on enrollment but keeps the current one', async () => {
    const reg = await register('mfarevoke@example.com');
    const current = reg.body.data.accessToken;
    const other = await request(app)
      .post('/api/auth/login')
      .send({ email: 'mfarevoke@example.com', password: PASSWORD });

    const setup = await request(app)
      .post('/api/auth/mfa/setup')
      .set('Authorization', `Bearer ${current}`)
      .send({ password: PASSWORD });
    await request(app)
      .post('/api/auth/mfa/confirm')
      .set('Authorization', `Bearer ${current}`)
      .send({ code: totp(setup.body.data.secret) });

    const otherMe = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${other.body.data.accessToken}`);
    expect(otherMe.status).toBe(401);

    const currentMe = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${current}`);
    expect(currentMe.status).toBe(200);
  });
});

describe('session limits and cache', () => {
  it('evicts the oldest session beyond the configured cap', async () => {
    const reg = await register('cap@example.com');
    const firstToken = reg.body.data.accessToken;

    for (let i = 0; i < 12; i += 1) {
      await request(app).post('/api/auth/login').send({ email: 'cap@example.com', password: PASSWORD });
    }

    const me = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${firstToken}`);
    expect(me.status).toBe(401);

    const newLogin = await request(app)
      .post('/api/auth/login')
      .send({ email: 'cap@example.com', password: PASSWORD });
    const list = await request(app)
      .get('/api/auth/sessions')
      .set('Authorization', `Bearer ${newLogin.body.data.accessToken}`);
    expect(list.body.data.sessions.length).toBeLessThanOrEqual(10);
  });

  it('invalidates cached sessions immediately on logout', async () => {
    const reg = await register('cache@example.com');
    const { accessToken } = reg.body.data;

    await request(app).get('/api/auth/me').set('Authorization', `Bearer ${accessToken}`);
    await request(app)
      .post('/api/auth/logout')
      .send({ refreshToken: refreshToken(reg) });

    const me = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${accessToken}`);
    expect(me.status).toBe(401);
  });
});

describe('observability', () => {
  it('exposes Prometheus metrics to a loopback scraper', async () => {
    await request(app).get('/api/health');
    const res = await request(app).get('/metrics');
    expect(res.status).toBe(200);
    expect(res.text).toContain('http_requests_total');
    expect(res.text).toContain('http_request_duration_seconds');
    expect(res.text).toContain('mongo_connection_up 1');
  });

  it('does not leak unbounded path labels', async () => {
    await request(app).get('/api/random-one-off-path-zzz');
    const res = await request(app).get('/metrics');
    expect(res.text).not.toContain('random-one-off-path-zzz');
    expect(res.text).toContain('route="/other"');
  });

  it('ignores an unsafe client-supplied request id', async () => {
    const res = await request(app).get('/api/health').set('X-Request-Id', 'bad id with spaces and "quotes"');
    expect(res.headers['x-request-id']).not.toBe('bad id with spaces and "quotes"');
    expect(res.headers['x-request-id']).toMatch(/^[A-Za-z0-9-]{36}$/);
  });
});

describe('reauth throttling', () => {
  it('blocks unlimited password guessing on change-password', async () => {
    const reg = await register('reauth-change@example.com');
    const token = reg.body.data.accessToken;

    let last;
    for (let i = 0; i < 6; i += 1) {
      last = await request(app)
        .post('/api/auth/change-password')
        .set('Authorization', `Bearer ${token}`)
        .send({ currentPassword: `Wrong-Passw0rd-${i}!`, newPassword: 'An0ther-Str0ng-Pass!' });
    }

    expect(last.status).toBe(429);
    expect(last.body.error.code).toBe('reauth_locked');

    // The correct password must also be refused while locked, otherwise the
    // limit would not stop guessing.
    const correct = await request(app)
      .post('/api/auth/change-password')
      .set('Authorization', `Bearer ${token}`)
      .send({ currentPassword: PASSWORD, newPassword: 'An0ther-Str0ng-Pass!' });
    expect(correct.status).toBe(429);
  });

  it('blocks unlimited password guessing on mfa/setup', async () => {
    const reg = await register('reauth-setup@example.com');
    const token = reg.body.data.accessToken;

    let last;
    for (let i = 0; i < 6; i += 1) {
      last = await request(app)
        .post('/api/auth/mfa/setup')
        .set('Authorization', `Bearer ${token}`)
        .send({ password: `Wrong-Passw0rd-${i}!` });
    }

    expect(last.status).toBe(429);
    expect(last.body.error.code).toBe('reauth_locked');
  });

  it('blocks unlimited code guessing on mfa/disable', async () => {
    const { accessToken } = await enableMfaAccount('reauth-disable@example.com');

    let last;
    for (let i = 0; i < 6; i += 1) {
      last = await request(app)
        .post('/api/auth/mfa/disable')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ password: PASSWORD, code: '000000' });
    }

    expect(last.status).toBe(429);
    expect(last.body.error.code).toBe('reauth_locked');
  });

  it('resets the reauth budget after a successful password check', async () => {
    const reg = await register('reauth-reset@example.com');
    const token = reg.body.data.accessToken;

    for (let i = 0; i < 4; i += 1) {
      await request(app)
        .post('/api/auth/mfa/setup')
        .set('Authorization', `Bearer ${token}`)
        .send({ password: `Wrong-Passw0rd-${i}!` });
    }

    const ok = await request(app)
      .post('/api/auth/mfa/setup')
      .set('Authorization', `Bearer ${token}`)
      .send({ password: PASSWORD });
    expect(ok.status).toBe(200);

    for (let i = 0; i < 4; i += 1) {
      const res = await request(app)
        .post('/api/auth/mfa/setup')
        .set('Authorization', `Bearer ${token}`)
        .send({ password: `Wrong-Passw0rd-again-${i}!` });
      expect(res.status).toBe(400);
    }
  });
});

describe('MFA lockout cannot be reset by re-login', () => {
  it('accumulates bad MFA codes across repeated password logins', async () => {
    await enableMfaAccount('mfa-reset-bypass@example.com');

    let blocked = false;
    let badAttempts = 0;

    for (let round = 0; round < 5 && !blocked; round += 1) {
      const login = await request(app)
        .post('/api/auth/login')
        .send({ email: 'mfa-reset-bypass@example.com', password: PASSWORD });
      expect(login.body.data.mfaRequired).toBe(true);

      for (let i = 0; i < 4; i += 1) {
        const res = await request(app)
          .post('/api/auth/login/mfa')
          .send({ mfaToken: login.body.data.mfaToken, code: '000000' });
        if (res.status === 429) {
          blocked = true;
          break;
        }
        badAttempts += 1;
      }
    }

    expect(blocked).toBe(true);
    expect(badAttempts).toBeLessThan(20);
  });
});

describe('breached password policy', () => {
  it('is disabled in tests so registration is unaffected', async () => {
    const res = await register('breach@example.com');
    expect(res.status).toBe(201);
  });
});

describe('TOTP replay protection', () => {
  it('rejects reusing the same TOTP code for a second login', async () => {
    const reg = await register('totpreplay@example.com');
    const token = reg.body.data.accessToken;
    const setup = await request(app)
      .post('/api/auth/mfa/setup')
      .set('Authorization', `Bearer ${token}`)
      .send({ password: PASSWORD });
    const secret = setup.body.data.secret;
    await request(app)
      .post('/api/auth/mfa/confirm')
      .set('Authorization', `Bearer ${token}`)
      .send({ code: totp(secret) });

    const code = totp(secret);
    const first = await request(app)
      .post('/api/auth/login')
      .send({ email: 'totpreplay@example.com', password: PASSWORD });
    const ok = await request(app)
      .post('/api/auth/login/mfa')
      .send({ mfaToken: first.body.data.mfaToken, code });
    expect(ok.status).toBe(200);

    const second = await request(app)
      .post('/api/auth/login')
      .send({ email: 'totpreplay@example.com', password: PASSWORD });
    const replay = await request(app)
      .post('/api/auth/login/mfa')
      .send({ mfaToken: second.body.data.mfaToken, code });
    expect(replay.status).toBe(401);
    expect(replay.body.error.code).toBe('invalid_mfa_code');
  });

  it('still accepts a fresh code after the previous step was consumed', async () => {
    const reg = await register('totpnext@example.com');
    const token = reg.body.data.accessToken;
    const setup = await request(app)
      .post('/api/auth/mfa/setup')
      .set('Authorization', `Bearer ${token}`)
      .send({ password: PASSWORD });
    const secret = setup.body.data.secret;
    await request(app)
      .post('/api/auth/mfa/confirm')
      .set('Authorization', `Bearer ${token}`)
      .send({ code: totp(secret) });

    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'totpnext@example.com', password: PASSWORD });
    const first = await request(app)
      .post('/api/auth/login/mfa')
      .send({ mfaToken: login.body.data.mfaToken, code: totp(secret) });
    expect(first.status).toBe(200);

    const next = await request(app)
      .post('/api/auth/login')
      .send({ email: 'totpnext@example.com', password: PASSWORD });
    const later = await request(app)
      .post('/api/auth/login/mfa')
      .send({ mfaToken: next.body.data.mfaToken, code: totp(secret, { time: Date.now() + 30000 }) });
    expect(later.status).toBe(200);
  });
});

describe('refresh grace replay', () => {
  it('allows a rotated token to be replayed at most once', async () => {
    const reg = await register('graceonce@example.com');
    const original = refreshToken(reg);

    const first = await request(app)
      .post('/api/auth/refresh')
      .set('Cookie', cookieHeader(reg))
      .set('X-CSRF-Token', csrfToken(reg))
      .send({});
    expect(first.status).toBe(200);

    const replay = await request(app).post('/api/auth/refresh').send({ refreshToken: original });
    expect(replay.status).toBe(200);
    expect(refreshToken(replay)).toBeTruthy();

    const secondReplay = await request(app).post('/api/auth/refresh').send({ refreshToken: original });
    expect(secondReplay.status).toBe(401);
  });

  it('rejects an exhausted grace replay without revoking the client’s live sessions', async () => {
    const reg = await register('gracesafe@example.com');
    const original = refreshToken(reg);

    const rotated = await request(app)
      .post('/api/auth/refresh')
      .set('Cookie', cookieHeader(reg))
      .set('X-CSRF-Token', csrfToken(reg))
      .send({});
    expect(rotated.status).toBe(200);

    const replay = await request(app).post('/api/auth/refresh').send({ refreshToken: original });
    expect(replay.status).toBe(200);

    const exhausted = await request(app).post('/api/auth/refresh').send({ refreshToken: original });
    expect(exhausted.status).toBe(401);

    // The session minted by the honest rotation must still work: a third
    // request from a parallel tab must not sign the user out of everything.
    const live = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: refreshToken(replay) });
    expect(live.status).toBe(200);
  });

  it('still revokes the family when a token is replayed after the grace window', async () => {
    const reg = await register('graceslow@example.com');
    const original = refreshToken(reg);

    const rotated = await request(app)
      .post('/api/auth/refresh')
      .set('Cookie', cookieHeader(reg))
      .set('X-CSRF-Token', csrfToken(reg))
      .send({});
    expect(rotated.status).toBe(200);

    const Session = require('../src/models/Session');
    await Session.updateMany(
      { revokedReason: 'rotated' },
      { $set: { rotatedAt: new Date(Date.now() - 60_000), graceReplayUsedAt: null } },
    );

    const reuse = await request(app).post('/api/auth/refresh').send({ refreshToken: original });
    expect(reuse.status).toBe(401);

    const denied = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: refreshToken(rotated) });
    expect(denied.status).toBe(401);
  });
});

describe('refresh ordering', () => {
  it('does not rotate or mint a session when the token version is stale', async () => {
    const reg = await register('staleversion@example.com');
    const User = require('../src/models/User');
    const Session = require('../src/models/Session');

    await User.updateOne({ email: 'staleversion@example.com' }, { $inc: { tokenVersion: 1 } });
    const before = await Session.countDocuments({});

    const res = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: refreshToken(reg) });
    expect(res.status).toBe(401);

    const after = await Session.countDocuments({});
    expect(after).toBe(before);
  });
});

describe('distributed lockout', () => {
  it('blocks once the attempt budget is exhausted', async () => {
    const loginThrottle = require('../src/services/loginThrottle');
    const email = 'distributed-lock@example.com';
    loginThrottle.clearAll();

    const results = [];
    for (let i = 0; i < 6; i += 1) {
      results.push((await loginThrottle.reserveAttempt(loginThrottle.LOGIN_SCOPE, email)).allowed);
    }
    expect(results).toEqual([true, true, true, true, true, false]);
    expect(await loginThrottle.isLocked(loginThrottle.LOGIN_SCOPE, email)).toBe(true);
  });

  it('keeps the reauth budget separate from the login budget', async () => {
    const loginThrottle = require('../src/services/loginThrottle');
    const email = 'scoped@example.com';
    loginThrottle.clearAll();

    for (let i = 0; i < 5; i += 1) {
      await loginThrottle.reserveAttempt(loginThrottle.REAUTH_SCOPE, email);
    }

    expect((await loginThrottle.reserveAttempt(loginThrottle.REAUTH_SCOPE, email)).allowed).toBe(false);
    expect((await loginThrottle.reserveAttempt(loginThrottle.LOGIN_SCOPE, email)).allowed).toBe(true);
  });

  it('releases a reserved slot after a successful check', async () => {
    const loginThrottle = require('../src/services/loginThrottle');
    const email = 'release@example.com';
    loginThrottle.clearAll();

    for (let i = 0; i < 4; i += 1) {
      expect((await loginThrottle.reserveAttempt(loginThrottle.LOGIN_SCOPE, email)).allowed).toBe(true);
    }
    await loginThrottle.releaseAttempt(loginThrottle.LOGIN_SCOPE, email);

    // Four attempts minus one released leaves three, so two more may proceed
    // before the limit of five is reached.
    expect((await loginThrottle.reserveAttempt(loginThrottle.LOGIN_SCOPE, email)).allowed).toBe(true);
    expect((await loginThrottle.reserveAttempt(loginThrottle.LOGIN_SCOPE, email)).allowed).toBe(true);
    expect((await loginThrottle.reserveAttempt(loginThrottle.LOGIN_SCOPE, email)).allowed).toBe(false);
  });

  it('does not let a release unlock an already locked account', async () => {
    const loginThrottle = require('../src/services/loginThrottle');
    const email = 'no-unlock@example.com';
    loginThrottle.clearAll();

    for (let i = 0; i < 5; i += 1) {
      await loginThrottle.reserveAttempt(loginThrottle.LOGIN_SCOPE, email);
    }
    expect((await loginThrottle.reserveAttempt(loginThrottle.LOGIN_SCOPE, email)).allowed).toBe(false);

    await loginThrottle.releaseAttempt(loginThrottle.LOGIN_SCOPE, email);
    expect(await loginThrottle.isLocked(loginThrottle.LOGIN_SCOPE, email)).toBe(true);
    expect((await loginThrottle.reserveAttempt(loginThrottle.LOGIN_SCOPE, email)).allowed).toBe(false);
  });
});

describe('throttle atomicity under concurrency', () => {
  const CONCURRENCY = 40;

  function tally(results) {
    return results.reduce((acc, r) => {
      acc[r.status] = (acc[r.status] || 0) + 1;
      return acc;
    }, {});
  }

  it('allows at most maxAttempts parallel login attempts', async () => {
    await register('concurrent-login@example.com');
    const max = require('../src/config').config.security.loginMaxAttempts;

    const results = await Promise.all(
      Array.from({ length: CONCURRENCY }, (_, i) =>
        request(app)
          .post('/api/auth/login')
          .send({ email: 'concurrent-login@example.com', password: `Wrong-Passw0rd-${i}!` }),
      ),
    );

    const counts = tally(results);
    expect(counts[429]).toBe(CONCURRENCY - max);
    expect((counts[401] || 0) + (counts[400] || 0)).toBeLessThanOrEqual(max);
  });

  it('allows at most maxAttempts parallel reauth attempts', async () => {
    const reg = await register('concurrent-reauth@example.com');
    const token = reg.body.data.accessToken;
    const max = require('../src/config').config.security.reauthMaxAttempts;

    const results = await Promise.all(
      Array.from({ length: CONCURRENCY }, (_, i) =>
        request(app)
          .post('/api/auth/mfa/setup')
          .set('Authorization', `Bearer ${token}`)
          .send({ password: `Wrong-Passw0rd-${i}!` }),
      ),
    );

    const counts = tally(results);
    expect(counts[429]).toBe(CONCURRENCY - max);
  });

  it('allows at most maxAttempts parallel MFA code attempts', async () => {
    await enableMfaAccount('concurrent-mfa@example.com');
    const max = require('../src/config').config.security.loginMaxAttempts;

    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'concurrent-mfa@example.com', password: PASSWORD });
    const mfaToken = login.body.data.mfaToken;

    const results = await Promise.all(
      Array.from({ length: CONCURRENCY }, () =>
        request(app).post('/api/auth/login/mfa').send({ mfaToken, code: '000000' }),
      ),
    );

    const counts = tally(results);
    expect(counts[429]).toBe(CONCURRENCY - max);
  });
});
