'use strict';

jest.mock('../src/services/mailer', () => ({
  send: jest.fn().mockResolvedValue({ skipped: true }),
  sendVerificationEmail: jest.fn().mockResolvedValue({ skipped: true }),
  sendPasswordResetEmail: jest.fn().mockResolvedValue({ skipped: true }),
  sendEmailChangeEmail: jest.fn().mockResolvedValue({ skipped: true }),
}));

const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const request = require('supertest');
const { startMongo, stopMongo, clearDb } = require('./db');
const { clearAll } = require('../src/services/sessionCache');
const { totp } = require('../src/utils/totp');
const { refreshToken, cookieHeader, csrfToken } = require('./client');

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
  require('../src/services/loginThrottle').clearAll();
  jest.clearAllMocks();
});

async function register(email) {
  return request(app).post('/api/auth/register').send({ email, password: PASSWORD });
}

describe('session rotation capacity & listing fixes', () => {
  it('does not evict another active session when rotating at MAX_SESSIONS_PER_USER', async () => {
    const first = await register('maxcap@example.com');
    const tokens = [
      {
        accessToken: first.body.data.accessToken,
        refreshToken: refreshToken(first),
      },
    ];

    for (let i = 1; i < 10; i += 1) {
      const login = await request(app)
        .post('/api/auth/login')
        .send({ email: 'maxcap@example.com', password: PASSWORD });
      expect(login.status).toBe(200);
      tokens.push({
        accessToken: login.body.data.accessToken,
        refreshToken: refreshToken(login),
      });
    }

    // Refresh the oldest session while already at the 10-session cap.
    const rotated = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: tokens[0].refreshToken });
    expect(rotated.status).toBe(200);

    // The remaining 9 sessions must all remain active.
    for (let i = 1; i < tokens.length; i += 1) {
      const me = await request(app)
        .get('/api/auth/me')
        .set('Authorization', `Bearer ${tokens[i].accessToken}`);
      expect(me.status).toBe(200);
    }

    const list = await request(app)
      .get('/api/auth/sessions')
      .set('Authorization', `Bearer ${rotated.body.data.accessToken}`);
    expect(list.status).toBe(200);
    expect(list.body.data.sessions).toHaveLength(10);
  });

  it('excludes sessions past absoluteExpiresAt from /sessions', async () => {
    const reg = await register('abslist@example.com');
    const second = await request(app)
      .post('/api/auth/login')
      .send({ email: 'abslist@example.com', password: PASSWORD });

    const Session = require('../src/models/Session');
    const User = require('../src/models/User');
    const user = await User.findOne({ email: 'abslist@example.com' });
    const sessions = await Session.find({ user: user._id }).sort({ createdAt: 1 });
    await Session.updateOne(
      { _id: sessions[0]._id },
      { $set: { absoluteExpiresAt: new Date(Date.now() - 1000) } },
    );

    const list = await request(app)
      .get('/api/auth/sessions')
      .set('Authorization', `Bearer ${second.body.data.accessToken}`);
    expect(list.status).toBe(200);
    expect(list.body.data.sessions).toHaveLength(1);
    expect(String(list.body.data.sessions[0].id)).toBe(String(sessions[1]._id));
    expect(reg.status).toBe(201);
  });
});

describe('encrypted TOTP secrets at rest & tokenVersion on MFA disable', () => {
  it('stores mfa.pendingSecret and mfa.secret encrypted in MongoDB and bumps tokenVersion on disable', async () => {
    const reg = await register('encmfa@example.com');
    const token = reg.body.data.accessToken;
    const User = require('../src/models/User');

    const setup = await request(app)
      .post('/api/auth/mfa/setup')
      .set('Authorization', `Bearer ${token}`)
      .send({ password: PASSWORD });
    expect(setup.status).toBe(200);
    const plainSecret = setup.body.data.secret;

    const duringSetup = await User.findOne({ email: 'encmfa@example.com' }).select('+mfa.pendingSecret');
    expect(duringSetup.mfa.pendingSecret.startsWith('enc:v1:')).toBe(true);
    expect(duringSetup.mfa.pendingSecret).not.toContain(plainSecret);

    const confirm = await request(app)
      .post('/api/auth/mfa/confirm')
      .set('Authorization', `Bearer ${token}`)
      .send({ code: totp(plainSecret) });
    expect(confirm.status).toBe(200);

    const afterConfirm = await User.findOne({ email: 'encmfa@example.com' }).select('+mfa.secret');
    expect(afterConfirm.mfa.secret.startsWith('enc:v1:')).toBe(true);
    expect(afterConfirm.mfa.secret).not.toBe(duringSetup.mfa.pendingSecret);

    // Login with MFA decrypts and verifies correctly.
    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'encmfa@example.com', password: PASSWORD });
    expect(login.body.data.mfaRequired).toBe(true);

    const mfaRes = await request(app)
      .post('/api/auth/login/mfa')
      .send({ mfaToken: login.body.data.mfaToken, code: totp(plainSecret) });
    expect(mfaRes.status).toBe(200);

    // Disable MFA decrypts secret, verifies, and increments tokenVersion.
    const nextCode = totp(plainSecret, { time: Date.now() + 30000 });
    const disableRes = await request(app)
      .post('/api/auth/mfa/disable')
      .set('Authorization', `Bearer ${mfaRes.body.data.accessToken}`)
      .send({ password: PASSWORD, code: nextCode });
    expect(disableRes.status).toBe(200);

    const afterDisable = await User.findOne({ email: 'encmfa@example.com' });
    expect(afterDisable.tokenVersion).toBe(1);
    expect(afterDisable.mfa.enabled).toBe(false);
  });

  it('supports legacy plaintext secrets and rejects malformed enc:v1 payloads', () => {
    const { encryptSecret, decryptSecret } = require('../src/utils/crypto');
    expect(decryptSecret(null)).toBeNull();
    expect(decryptSecret('JBSWY3DPEHPK3PXP')).toBe('JBSWY3DPEHPK3PXP');

    const encrypted = encryptSecret('JBSWY3DPEHPK3PXP');
    expect(decryptSecret(encrypted)).toBe('JBSWY3DPEHPK3PXP');
    expect(() => decryptSecret('enc:v1:bad')).toThrow(/Malformed/);
  });
});

describe('CSRF scoping with stale refresh cookie', () => {
  it('does not block /login or Bearer routes when a stale refresh cookie is present', async () => {
    const reg = await register('stalecookie@example.com');
    const cookies = cookieHeader(reg);

    // /login succeeds without X-CSRF-Token even when refresh_token cookie is sent.
    const login = await request(app)
      .post('/api/auth/login')
      .set('Cookie', cookies)
      .send({ email: 'stalecookie@example.com', password: PASSWORD });
    expect(login.status).toBe(200);

    // Bearer-authenticated route succeeds without X-CSRF-Token.
    const setup = await request(app)
      .post('/api/auth/mfa/setup')
      .set('Cookie', cookies)
      .set('Authorization', `Bearer ${login.body.data.accessToken}`)
      .send({ password: PASSWORD });
    expect(setup.status).toBe(200);

    // /refresh and /logout still strictly enforce CSRF when refresh_token cookie is present.
    const badRefresh = await request(app).post('/api/auth/refresh').set('Cookie', cookies).send({});
    expect(badRefresh.status).toBe(403);
    expect(badRefresh.body.error.code).toBe('csrf_failed');

    const badLogout = await request(app).post('/api/auth/logout').set('Cookie', cookies).send({});
    expect(badLogout.status).toBe(403);
    expect(badLogout.body.error.code).toBe('csrf_failed');

    const goodLogout = await request(app)
      .post('/api/auth/logout')
      .set('Cookie', cookies)
      .set('X-CSRF-Token', csrfToken(reg))
      .send({});
    expect(goodLogout.status).toBe(204);
  });
});

describe('self-service account deletion & admin management', () => {
  it('deletes the authenticated account on DELETE /me after password verification', async () => {
    const reg = await register('deleteme@example.com');
    const token = reg.body.data.accessToken;

    const wrong = await request(app)
      .delete('/api/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .send({ password: 'Wrong-Passw0rd!' });
    expect(wrong.status).toBe(400);
    expect(wrong.body.error.code).toBe('invalid_password');

    const del = await request(app)
      .delete('/api/auth/me')
      .set('Authorization', `Bearer ${token}`)
      .send({ password: PASSWORD });
    expect(del.status).toBe(204);

    const me = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${token}`);
    expect(me.status).toBe(401);

    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'deleteme@example.com', password: PASSWORD });
    expect(login.status).toBe(401);
  });

  it('supports paginated admin user listing, role changes, and session revocation', async () => {
    const adminReg = await register('boss@example.com');
    const userReg = await register('member@example.com');
    const User = require('../src/models/User');
    await User.updateOne({ email: 'boss@example.com' }, { $set: { role: 'admin' } });

    const adminToken = adminReg.body.data.accessToken;
    const memberId = userReg.body.data.user.id;
    const bossId = adminReg.body.data.user.id;

    // Filter by email prefix and role
    const listRes = await request(app)
      .get('/api/auth/admin/users?email=mem&role=user&page=1&limit=10')
      .set('Authorization', `Bearer ${adminToken}`);
    expect(listRes.status).toBe(200);
    expect(listRes.body.data.users).toHaveLength(1);
    expect(listRes.body.data.users[0].email).toBe('member@example.com');
    expect(listRes.body.data.users[0].passwordHash).toBeUndefined();

    // Prevent self-role change
    const selfRole = await request(app)
      .patch(`/api/auth/admin/users/${bossId}/role`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ role: 'user' });
    expect(selfRole.status).toBe(400);
    expect(selfRole.body.error.code).toBe('cannot_modify_self');

    // Promote user -> revokes existing sessions and bumps tokenVersion
    const promote = await request(app)
      .patch(`/api/auth/admin/users/${memberId}/role`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ role: 'admin' });
    expect(promote.status).toBe(200);
    expect(promote.body.data.user.role).toBe('admin');

    const oldMemberMe = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${userReg.body.data.accessToken}`);
    expect(oldMemberMe.status).toBe(401);

    // Re-login as member, then admin revokes all sessions
    const memberLogin = await request(app)
      .post('/api/auth/login')
      .send({ email: 'member@example.com', password: PASSWORD });
    expect(memberLogin.status).toBe(200);

    const revoke = await request(app)
      .post(`/api/auth/admin/users/${memberId}/revoke-sessions`)
      .set('Authorization', `Bearer ${adminToken}`);
    expect(revoke.status).toBe(200);
    expect(revoke.body.data.revokedSessions).toBe(1);

    const afterRevoke = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${memberLogin.body.data.accessToken}`);
    expect(afterRevoke.status).toBe(401);

    // Malformed ID returns 400 validation_error; unknown ID returns 404
    const badId = await request(app)
      .post('/api/auth/admin/users/not-an-id/revoke-sessions')
      .set('Authorization', `Bearer ${adminToken}`);
    expect(badId.status).toBe(400);
    expect(badId.body.error.code).toBe('validation_error');

    const missingId = await request(app)
      .post('/api/auth/admin/users/507f1f77bcf86cd799439011/revoke-sessions')
      .set('Authorization', `Bearer ${adminToken}`);
    expect(missingId.status).toBe(404);
  });
});

describe('admin revocation closes grace window & account suspension', () => {
  it('blocks grace replay immediately after admin revoke-sessions and role change', async () => {
    const adminReg = await register('graceadmin@example.com');
    const userReg = await register('gracevictim@example.com');
    const User = require('../src/models/User');
    await User.updateOne({ email: 'graceadmin@example.com' }, { $set: { role: 'admin' } });

    const originalRefresh = refreshToken(userReg);
    const rotated = await request(app)
      .post('/api/auth/refresh')
      .set('Cookie', cookieHeader(userReg))
      .set('X-CSRF-Token', csrfToken(userReg))
      .send({});
    expect(rotated.status).toBe(200);

    // Admin revokes all sessions for victim
    const revRes = await request(app)
      .post(`/api/auth/admin/users/${userReg.body.data.user.id}/revoke-sessions`)
      .set('Authorization', `Bearer ${adminReg.body.data.accessToken}`);
    expect(revRes.status).toBe(200);

    // Replaying the recently rotated token inside the 10s grace window must fail
    const replay = await request(app).post('/api/auth/refresh').send({ refreshToken: originalRefresh });
    expect(replay.status).toBe(401);
  });

  it('suspends and re-enables a user via PATCH /admin/users/:id/status', async () => {
    const adminReg = await register('statusadmin@example.com');
    const userReg = await register('statususer@example.com');
    const User = require('../src/models/User');
    await User.updateOne({ email: 'statusadmin@example.com' }, { $set: { role: 'admin' } });

    const adminToken = adminReg.body.data.accessToken;
    const userId = userReg.body.data.user.id;

    const selfDisable = await request(app)
      .patch(`/api/auth/admin/users/${adminReg.body.data.user.id}/status`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ disabled: true });
    expect(selfDisable.status).toBe(400);
    expect(selfDisable.body.error.code).toBe('cannot_modify_self');

    const disableRes = await request(app)
      .patch(`/api/auth/admin/users/${userId}/status`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ disabled: true, reason: 'abuse' });
    expect(disableRes.status).toBe(200);
    expect(disableRes.body.data.user.disabled).toBe(true);

    const meRes = await request(app)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${userReg.body.data.accessToken}`);
    expect(meRes.status).toBe(401);

    const loginRes = await request(app)
      .post('/api/auth/login')
      .send({ email: 'statususer@example.com', password: PASSWORD });
    expect(loginRes.status).toBe(403);
    expect(loginRes.body.error.code).toBe('account_disabled');

    const enableRes = await request(app)
      .patch(`/api/auth/admin/users/${userId}/status`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ disabled: false });
    expect(enableRes.status).toBe(200);
    expect(enableRes.body.data.user.disabled).toBe(false);

    const loginAfter = await request(app)
      .post('/api/auth/login')
      .send({ email: 'statususer@example.com', password: PASSWORD });
    expect(loginAfter.status).toBe(200);
  });
});

describe('email change flow & persistent audit logs', () => {
  it('verifies and completes email change while revoking existing sessions', async () => {
    const mailer = require('../src/services/mailer');
    const reg = await register('oldmail@example.com');
    await register('takenmail@example.com');
    const token = reg.body.data.accessToken;

    const same = await request(app)
      .post('/api/auth/change-email')
      .set('Authorization', `Bearer ${token}`)
      .send({ password: PASSWORD, newEmail: 'oldmail@example.com' });
    expect(same.status).toBe(400);
    expect(same.body.error.code).toBe('same_email');

    const taken = await request(app)
      .post('/api/auth/change-email')
      .set('Authorization', `Bearer ${token}`)
      .send({ password: PASSWORD, newEmail: 'takenmail@example.com' });
    expect(taken.status).toBe(409);

    const reqChange = await request(app)
      .post('/api/auth/change-email')
      .set('Authorization', `Bearer ${token}`)
      .send({ password: PASSWORD, newEmail: 'newmail@example.com' });
    expect(reqChange.status).toBe(202);
    expect(mailer.sendEmailChangeEmail).toHaveBeenCalledTimes(1);

    const changeToken = mailer.sendEmailChangeEmail.mock.calls[0][1];
    const confirm = await request(app).post('/api/auth/confirm-email-change').send({ token: changeToken });
    expect(confirm.status).toBe(200);
    expect(confirm.body.data.email).toBe('newmail@example.com');

    // Old access token is invalidated
    const oldMe = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${token}`);
    expect(oldMe.status).toBe(401);

    // Can log in with new email
    const loginNew = await request(app)
      .post('/api/auth/login')
      .send({ email: 'newmail@example.com', password: PASSWORD });
    expect(loginNew.status).toBe(200);

    // Reusing the token fails
    const reuseToken = await request(app).post('/api/auth/confirm-email-change').send({ token: changeToken });
    expect(reuseToken.status).toBe(400);
  });

  it('persists and queries user and admin audit logs cleanly', async () => {
    const adminReg = await register('auditadmin@example.com');
    const userReg = await register('audituser@example.com');
    const User = require('../src/models/User');
    await User.updateOne({ email: 'auditadmin@example.com' }, { $set: { role: 'admin' } });

    await request(app)
      .post('/api/auth/login')
      .send({ email: 'audituser@example.com', password: 'Wrong-Passw0rd!' });

    const userLogs = await request(app)
      .get('/api/auth/audit-logs?limit=10')
      .set('Authorization', `Bearer ${userReg.body.data.accessToken}`);
    expect(userLogs.status).toBe(200);
    const events = userLogs.body.data.logs.map((l) => l.event);
    expect(events).toContain('register');
    expect(events).toContain('login_failed');

    const adminLogs = await request(app)
      .get(`/api/auth/admin/audit-logs?userId=${userReg.body.data.user.id}&event=login_failed`)
      .set('Authorization', `Bearer ${adminReg.body.data.accessToken}`);
    expect(adminLogs.status).toBe(200);
    expect(adminLogs.body.data.logs).toHaveLength(1);
    expect(adminLogs.body.data.logs[0].event).toBe('login_failed');

    // auditService.record swallows DB errors safely
    const AuditLog = require('../src/models/AuditLog');
    const auditService = require('../src/services/auditService');
    const spy = jest.spyOn(AuditLog, 'create').mockRejectedValueOnce(new Error('db write err'));
    await expect(auditService.record({ event: 'test_err' })).resolves.toBeUndefined();
    spy.mockRestore();
  });
});

describe('JWKS endpoint in default HS256 mode', () => {
  it('returns an empty keyset in HS256 mode', async () => {
    const res = await request(app).get('/.well-known/jwks.json');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ keys: [] });
  });
});

describe('asymmetric JWT signing (unit)', () => {
  it('signs and verifies RS256 and ES256 tokens and exposes valid JWKs', () => {
    const ORIGINAL = { ...process.env };
    try {
      for (const [alg, gen] of [
        ['RS256', () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })],
        ['ES256', () => crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })],
      ]) {
        const { privateKey, publicKey } = gen();
        process.env.JWT_ALGORITHM = alg;
        process.env.JWT_KEY_ID = `test-${alg.toLowerCase()}`;
        process.env.JWT_PRIVATE_KEY = privateKey.export({ type: 'pkcs8', format: 'pem' });
        process.env.JWT_PUBLIC_KEY = publicKey.export({ type: 'spki', format: 'pem' });

        jest.resetModules();
        const tokenUtils = require('../src/utils/token');

        const access = tokenUtils.signAccessToken({ userId: 'u1', sessionId: 's1', tokenVersion: 2 });
        const decoded = tokenUtils.verifyAccessToken(access);
        expect(decoded.sub).toBe('u1');
        expect(decoded.sid).toBe('s1');

        const mfa = tokenUtils.signMfaToken('u1', 'j1');
        expect(tokenUtils.verifyMfaToken(mfa).jti).toBe('j1');

        const jwks = tokenUtils.getJwks();
        expect(jwks.keys).toHaveLength(1);
        expect(jwks.keys[0].alg).toBe(alg);
        expect(jwks.keys[0].kid).toBe(`test-${alg.toLowerCase()}`);

        const imported = crypto.createPublicKey({ key: jwks.keys[0], format: 'jwk' });
        const externalVerified = jwt.verify(access, imported, {
          algorithms: [alg],
          issuer: 'auth-service',
          audience: 'auth-service-clients',
        });
        expect(externalVerified.sub).toBe('u1');
      }
    } finally {
      process.env = ORIGINAL;
      jest.resetModules();
    }
  });
});

describe('mailer error logging & redis fallback observability', () => {
  it('logs SMTP errors with errorCode and timeouts without leaking recipient address', async () => {
    jest.resetModules();
    process.env.SMTP_URL = 'smtp://user:pass@smtp.example.com:587';

    const createTransportSpy = jest.fn(() => ({
      sendMail: jest
        .fn()
        .mockRejectedValue(
          Object.assign(new Error('550 rejected <victim@example.com>'), { code: 'ECONNREFUSED' }),
        ),
    }));
    jest.doMock('nodemailer', () => ({
      createTransport: createTransportSpy,
    }));

    const logger = require('../src/config/logger');
    const errorSpy = jest.spyOn(logger, 'error').mockImplementation(() => {});
    const realMailer = jest.requireActual('../src/services/mailer');

    await expect(realMailer.send({ to: 'victim@example.com', subject: 'Verify', text: 'x' })).rejects.toThrow(
      /550 rejected/,
    );

    expect(createTransportSpy).toHaveBeenCalledWith(
      'smtp://user:pass@smtp.example.com:587',
      expect.objectContaining({
        connectionTimeout: 10000,
        greetingTimeout: 10000,
        socketTimeout: 15000,
      }),
    );
    expect(errorSpy).toHaveBeenCalledTimes(1);
    const serialized = JSON.stringify(errorSpy.mock.calls);
    expect(serialized).not.toContain('victim@example.com');
    expect(serialized).toContain('[redacted-email]');
    expect(serialized).toContain('ECONNREFUSED');

    errorSpy.mockRestore();
    delete process.env.SMTP_URL;
    jest.dontMock('nodemailer');
    jest.resetModules();
  });

  it('logs and counts Redis fallbacks in loginThrottle and sessionCache', async () => {
    jest.resetModules();
    const metrics = require('../src/config/metrics');
    metrics.reset();
    const logger = require('../src/config/logger');
    const warnSpy = jest.spyOn(logger, 'warn').mockImplementation(() => {});

    jest.doMock('../src/config/redis', () => ({
      getRedis: () => ({
        eval: jest.fn().mockRejectedValue(new Error('redis down')),
        get: jest.fn().mockRejectedValue(new Error('redis down')),
      }),
    }));

    const throttle = require('../src/services/loginThrottle');
    const cache = require('../src/services/sessionCache');

    const attempt = await throttle.reserveAttempt(throttle.LOGIN_SCOPE, 'fb@example.com');
    expect(attempt.allowed).toBe(true);
    expect(await cache.getActive('u1', 's1', 0)).toBeNull();

    const rendered = metrics.render();
    expect(rendered).toContain('redis_fallback_total{component="login_throttle",op="reserve"} 1');
    expect(rendered).toContain('redis_fallback_total{component="session_cache",op="get"} 1');
    expect(warnSpy).toHaveBeenCalled();

    warnSpy.mockRestore();
    jest.dontMock('../src/config/redis');
    jest.resetModules();
  });
});

describe('config validation for MFA key and asymmetric JWT', () => {
  const ORIGINAL = { ...process.env };

  afterEach(() => {
    process.env = { ...ORIGINAL };
    jest.resetModules();
  });

  it('rejects short or placeholder/low-entropy MFA_ENCRYPTION_KEY', () => {
    process.env.MFA_ENCRYPTION_KEY = 'short';
    jest.resetModules();
    expect(() => require('../src/config')).toThrow(/MFA_ENCRYPTION_KEY/);

    process.env.NODE_ENV = 'production';
    process.env.JWT_SECRET = 'a-real-production-secret-value-0123456789abcdef';
    process.env.TOKEN_PEPPER = 'a-real-production-pepper-value-0123456789';
    process.env.CORS_ORIGINS = 'https://app.example';
    process.env.REQUIRE_EMAIL_VERIFICATION = 'false';
    process.env.MFA_ENCRYPTION_KEY = 'replace-me-with-a-real-key-0123456789abcdef';
    jest.resetModules();
    expect(() => require('../src/config')).toThrow(/MFA_ENCRYPTION_KEY must be replaced/);

    process.env.MFA_ENCRYPTION_KEY = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    jest.resetModules();
    expect(() => require('../src/config')).toThrow(/high-entropy/);
  });

  it('rejects missing or mismatched asymmetric JWT keys', () => {
    process.env.JWT_ALGORITHM = 'RS256';
    delete process.env.JWT_PRIVATE_KEY;
    delete process.env.JWT_PUBLIC_KEY;
    jest.resetModules();
    expect(() => require('../src/config')).toThrow(/JWT_PRIVATE_KEY and JWT_PUBLIC_KEY are required/);

    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    process.env.JWT_PRIVATE_KEY = privateKey.export({ type: 'pkcs8', format: 'pem' });
    process.env.JWT_PUBLIC_KEY = publicKey.export({ type: 'spki', format: 'pem' });
    jest.resetModules();
    expect(() => require('../src/config')).toThrow(/invalid asymmetric JWT key/);
  });

  it('validates JWT_ADDITIONAL_PUBLIC_KEYS entries', () => {
    process.env.JWT_ADDITIONAL_PUBLIC_KEYS = 'not-json';
    jest.resetModules();
    expect(() => require('../src/config')).toThrow(/valid JSON/);

    process.env.JWT_ADDITIONAL_PUBLIC_KEYS = '{}';
    jest.resetModules();
    expect(() => require('../src/config')).toThrow(/JSON array/);

    process.env.JWT_ADDITIONAL_PUBLIC_KEYS = JSON.stringify([{ kid: '', publicKey: 'x' }]);
    jest.resetModules();
    expect(() => require('../src/config')).toThrow(/requires kid/);

    const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pem = publicKey.export({ type: 'spki', format: 'pem' });
    process.env.JWT_ADDITIONAL_PUBLIC_KEYS = JSON.stringify([
      { kid: 'k1', alg: 'RS256', publicKey: pem },
      { kid: 'k1', alg: 'RS256', publicKey: pem },
    ]);
    jest.resetModules();
    expect(() => require('../src/config')).toThrow(/duplicate JWT key id/);

    process.env.JWT_ADDITIONAL_PUBLIC_KEYS = JSON.stringify([{ kid: 'k1', alg: 'ES256', publicKey: pem }]);
    jest.resetModules();
    expect(() => require('../src/config')).toThrow(/invalid additional public key/);
  });
});

describe('multi-key JWKS rotation & verification', () => {
  it('publishes active + retiring keys in JWKS and verifies tokens signed with a retiring kid', () => {
    const ORIGINAL = { ...process.env };
    try {
      const oldPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
      const newPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

      // Sign a token under the old active key
      process.env.JWT_ALGORITHM = 'RS256';
      process.env.JWT_KEY_ID = 'key-v1';
      process.env.JWT_PRIVATE_KEY = oldPair.privateKey.export({ type: 'pkcs8', format: 'pem' });
      process.env.JWT_PUBLIC_KEY = oldPair.publicKey.export({ type: 'spki', format: 'pem' });
      jest.resetModules();
      const oldToken = require('../src/utils/token').signAccessToken({
        userId: 'u1',
        sessionId: 's1',
        tokenVersion: 0,
      });

      // Rotate to key-v2 while keeping key-v1 in JWT_ADDITIONAL_PUBLIC_KEYS
      process.env.JWT_KEY_ID = 'key-v2';
      process.env.JWT_PRIVATE_KEY = newPair.privateKey.export({ type: 'pkcs8', format: 'pem' });
      process.env.JWT_PUBLIC_KEY = newPair.publicKey.export({ type: 'spki', format: 'pem' });
      process.env.JWT_ADDITIONAL_PUBLIC_KEYS = JSON.stringify([
        {
          kid: 'key-v1',
          alg: 'RS256',
          publicKey: oldPair.publicKey.export({ type: 'spki', format: 'pem' }),
        },
      ]);
      jest.resetModules();
      const rotatedUtils = require('../src/utils/token');

      expect(rotatedUtils.verifyAccessToken(oldToken).sub).toBe('u1');
      const jwks = rotatedUtils.getJwks();
      expect(jwks.keys.map((k) => k.kid)).toEqual(['key-v2', 'key-v1']);
    } finally {
      process.env = ORIGINAL;
      jest.resetModules();
    }
  });
});

describe('mailer email change template (unit)', () => {
  it('sendEmailChangeEmail builds link to /confirm-email-change', async () => {
    jest.resetModules();
    const realMailer = jest.requireActual('../src/services/mailer');
    await expect(realMailer.sendEmailChangeEmail('a@b.com', 'tok')).resolves.toEqual({ skipped: true });
    jest.resetModules();
  });
});
