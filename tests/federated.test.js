'use strict';

const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const request = require('supertest');
const { startMongo, stopMongo, clearDb } = require('./db');
const { clearAll } = require('../src/services/sessionCache');
const { refreshToken } = require('./client');

jest.setTimeout(120000);

const PASSWORD = 'Str0ng-Passw0rd!';

function encodeCbor(value) {
  if (typeof value === 'number') {
    if (value >= 0) {
      if (value < 24) return Buffer.from([value]);
      if (value < 256) return Buffer.from([24, value]);
      if (value < 65536) {
        const b = Buffer.alloc(3);
        b[0] = 25;
        b.writeUInt16BE(value, 1);
        return b;
      }
      const b = Buffer.alloc(5);
      b[0] = 26;
      b.writeUInt32BE(value, 1);
      return b;
    }
    const n = -1 - value;
    if (n < 24) return Buffer.from([0x20 | n]);
    if (n < 256) return Buffer.from([0x38, n]);
    throw new Error('Unsupported negative int');
  }
  if (Buffer.isBuffer(value)) {
    const hdr =
      value.length < 24
        ? Buffer.from([0x40 | value.length])
        : value.length < 256
          ? Buffer.from([0x58, value.length])
          : (() => {
              const b = Buffer.alloc(3);
              b[0] = 0x59;
              b.writeUInt16BE(value.length, 1);
              return b;
            })();
    return Buffer.concat([hdr, value]);
  }
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8');
    const hdr = bytes.length < 24 ? Buffer.from([0x60 | bytes.length]) : Buffer.from([0x78, bytes.length]);
    return Buffer.concat([hdr, bytes]);
  }
  if (Array.isArray(value)) {
    const parts = [Buffer.from([0x80 | value.length])];
    for (const item of value) parts.push(encodeCbor(item));
    return Buffer.concat(parts);
  }
  if (value && typeof value === 'object') {
    const entries = value instanceof Map ? [...value.entries()] : Object.entries(value);
    const parts = [Buffer.from([0xa0 | entries.length])];
    for (const [k, v] of entries) {
      parts.push(encodeCbor(k));
      parts.push(encodeCbor(v));
    }
    return Buffer.concat(parts);
  }
  throw new Error('Unsupported CBOR type');
}

function buildPasskeyAttestation({ rpId, origin, challenge, credIdBuf, publicKeyJwk, signCount = 1 }) {
  const coseMap = new Map([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, Buffer.from(publicKeyJwk.x, 'base64url')],
    [-3, Buffer.from(publicKeyJwk.y, 'base64url')],
  ]);
  const coseBuf = encodeCbor(coseMap);
  const rpHash = crypto.createHash('sha256').update(rpId).digest();
  const flags = Buffer.from([0x45]); // UP + UV + AT
  const counterBuf = Buffer.alloc(4);
  counterBuf.writeUInt32BE(signCount, 0);
  const aaguid = Buffer.alloc(16, 0);
  const credLen = Buffer.alloc(2);
  credLen.writeUInt16BE(credIdBuf.length, 0);

  const authData = Buffer.concat([rpHash, flags, counterBuf, aaguid, credLen, credIdBuf, coseBuf]);
  const attestationObject = encodeCbor({ fmt: 'none', attStmt: {}, authData });
  const clientDataJSON = Buffer.from(
    JSON.stringify({ type: 'webauthn.create', challenge, origin }),
    'utf8',
  ).toString('base64url');

  return {
    id: credIdBuf.toString('base64url'),
    rawId: credIdBuf.toString('base64url'),
    response: {
      clientDataJSON,
      attestationObject: attestationObject.toString('base64url'),
    },
  };
}

function buildPasskeyAssertion({ rpId, origin, challenge, credId, privateKey, signCount }) {
  const rpHash = crypto.createHash('sha256').update(rpId).digest();
  const flags = Buffer.from([0x05]); // UP + UV
  const counterBuf = Buffer.alloc(4);
  counterBuf.writeUInt32BE(signCount, 0);
  const authData = Buffer.concat([rpHash, flags, counterBuf]);

  const clientDataBuf = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin }), 'utf8');
  const clientHash = crypto.createHash('sha256').update(clientDataBuf).digest();
  const signature = crypto.sign('sha256', Buffer.concat([authData, clientHash]), privateKey);

  return {
    id: credId,
    rawId: credId,
    response: {
      clientDataJSON: clientDataBuf.toString('base64url'),
      authenticatorData: authData.toString('base64url'),
      signature: signature.toString('base64url'),
    },
  };
}

describe('refresh query optimization & durable email outbox & webauthn', () => {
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
  });

  it('queries Session.findOne only once per refresh', async () => {
    const reg = await request(app)
      .post('/api/auth/register')
      .send({ email: 'singlequery@example.com', password: PASSWORD });
    const Session = require('../src/models/Session');
    const spy = jest.spyOn(Session, 'findOne');

    const res = await request(app)
      .post('/api/auth/refresh')
      .send({ refreshToken: refreshToken(reg) });
    expect(res.status).toBe(200);
    expect(spy).toHaveBeenCalledTimes(1);
    spy.mockRestore();
  });

  it('persists encrypted email outbox jobs on SMTP failure and retries to completion or dead-letter', async () => {
    const EmailOutbox = require('../src/models/EmailOutbox');
    const outbox = require('../src/services/emailOutbox');
    const { config } = require('../src/config');
    const prevSmtp = config.mail.smtpUrl;

    // Test enqueue, markSent, markFailed, processDue with explicit deliverFn
    const job = await outbox.enqueue({
      to: 'outbox@example.com',
      subject: 'Reset',
      text: 'secret-reset-token-123',
      html: '<p>reset</p>',
      kind: 'password_reset',
    });
    expect(job.encryptedPayload.startsWith('enc:v1:')).toBe(true);
    expect(job.encryptedPayload).not.toContain('outbox@example.com');
    expect(job.encryptedPayload).not.toContain('secret-reset-token-123');

    await outbox.markFailed(job, new Error('SMTP 421 for outbox@example.com'));
    const pending = await EmailOutbox.findById(job._id);
    expect(pending.status).toBe('pending');
    expect(pending.attempts).toBe(1);
    expect(pending.lastError).not.toContain('outbox@example.com');
    expect(pending.lastError).toContain('[redacted-email]');

    // Force nextAttemptAt due now and simulate delivery success
    await EmailOutbox.updateOne({ _id: job._id }, { $set: { nextAttemptAt: new Date(0) } });
    // Temporarily override smtpUrl property on frozen mail object via jest spy/mock on config?
    // config.mail is frozen, so test processDue via config mock or direct unit below; verify markSent directly here:
    await outbox.markSent(job._id);
    const sent = await EmailOutbox.findById(job._id);
    expect(sent.status).toBe('sent');
    expect(sent.sentAt).toBeTruthy();

    // Exhaust retries -> dead
    const job2 = await outbox.enqueue({
      to: 'dead@example.com',
      subject: 'Verify',
      text: 't',
      html: 'h',
    });
    await EmailOutbox.updateOne({ _id: job2._id }, { $set: { maxAttempts: 2 } });
    await outbox.markFailed({ _id: job2._id, attempts: 1, maxAttempts: 2, kind: 'general' }, 'down');
    const deadJob = await EmailOutbox.findById(job2._id);
    expect(deadJob.status).toBe('dead');
    expect(outbox.backoffMs(1)).toBe(15000);
    expect(outbox.backoffMs(2)).toBe(30000);
    expect(prevSmtp).toBe('');
  });

  it('registers, authenticates, detects cloning, and removes a WebAuthn passkey', async () => {
    const reg = await request(app)
      .post('/api/auth/register')
      .send({ email: 'passkey@example.com', password: PASSWORD });
    const token = reg.body.data.accessToken;

    const regOpts = await request(app)
      .post('/api/auth/webauthn/register/options')
      .set('Authorization', `Bearer ${token}`)
      .send({});
    expect(regOpts.status).toBe(200);
    const { challenge, rp } = regOpts.body.data;

    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const pubJwk = publicKey.export({ format: 'jwk' });
    const credIdBuf = crypto.randomBytes(32);
    const origin = 'http://localhost:5000';

    const attestationPayload = buildPasskeyAttestation({
      rpId: rp.id,
      origin,
      challenge,
      credIdBuf,
      publicKeyJwk: pubJwk,
      signCount: 1,
    });

    const verifyReg = await request(app)
      .post('/api/auth/webauthn/register/verify')
      .set('Authorization', `Bearer ${token}`)
      .send({ ...attestationPayload, name: 'Laptop TouchID', transports: ['internal'] });
    expect(verifyReg.status).toBe(201);
    expect(verifyReg.body.data.credential.name).toBe('Laptop TouchID');

    // Replaying registration challenge must fail
    const replayReg = await request(app)
      .post('/api/auth/webauthn/register/verify')
      .set('Authorization', `Bearer ${token}`)
      .send(attestationPayload);
    expect(replayReg.status).toBe(400);

    // List credentials
    const listRes = await request(app)
      .get('/api/auth/webauthn/credentials')
      .set('Authorization', `Bearer ${token}`);
    expect(listRes.status).toBe(200);
    expect(listRes.body.data.credentials).toHaveLength(1);

    // Start passkey login
    const loginOpts = await request(app)
      .post('/api/auth/webauthn/login/options')
      .send({ email: 'passkey@example.com' });
    expect(loginOpts.status).toBe(200);
    expect(loginOpts.body.data.publicKey.allowCredentials).toHaveLength(1);

    const assertion = buildPasskeyAssertion({
      rpId: rp.id,
      origin,
      challenge: loginOpts.body.data.publicKey.challenge,
      credId: credIdBuf.toString('base64url'),
      privateKey,
      signCount: 2,
    });

    const loginVerify = await request(app)
      .post('/api/auth/webauthn/login/verify')
      .send({ challengeToken: loginOpts.body.data.challengeToken, ...assertion });
    expect(loginVerify.status).toBe(200);
    expect(loginVerify.body.data.accessToken).toBeDefined();

    // Replaying login challengeToken must fail
    const replayLogin = await request(app)
      .post('/api/auth/webauthn/login/verify')
      .send({ challengeToken: loginOpts.body.data.challengeToken, ...assertion });
    expect(replayLogin.status).toBe(401);

    // Cloned counter regression (signCount <= stored counter 2) must fail
    const cloneOpts = await request(app).post('/api/auth/webauthn/login/options').send({});
    const cloneAssertion = buildPasskeyAssertion({
      rpId: rp.id,
      origin,
      challenge: cloneOpts.body.data.publicKey.challenge,
      credId: credIdBuf.toString('base64url'),
      privateKey,
      signCount: 2,
    });
    const cloneRes = await request(app)
      .post('/api/auth/webauthn/login/verify')
      .send({ challengeToken: cloneOpts.body.data.challengeToken, ...cloneAssertion });
    expect(cloneRes.status).toBe(401);
    expect(cloneRes.body.error.code).toBe('webauthn_counter_invalid');

    // Origin mismatch fails
    const badOriginOpts = await request(app).post('/api/auth/webauthn/login/options').send({});
    const badOriginAssertion = buildPasskeyAssertion({
      rpId: rp.id,
      origin: 'https://evil.example',
      challenge: badOriginOpts.body.data.publicKey.challenge,
      credId: credIdBuf.toString('base64url'),
      privateKey,
      signCount: 5,
    });
    const badOriginRes = await request(app)
      .post('/api/auth/webauthn/login/verify')
      .send({ challengeToken: badOriginOpts.body.data.challengeToken, ...badOriginAssertion });
    expect(badOriginRes.status).toBe(403);

    // Delete credential
    const credId = credIdBuf.toString('base64url');
    const delRes = await request(app)
      .delete(`/api/auth/webauthn/credentials/${credId}`)
      .set('Authorization', `Bearer ${token}`);
    expect(delRes.status).toBe(204);

    const delMissing = await request(app)
      .delete(`/api/auth/webauthn/credentials/${credId}`)
      .set('Authorization', `Bearer ${token}`);
    expect(delMissing.status).toBe(404);
  });

  it('rejects malformed or invalid WebAuthn registration and authentication inputs', async () => {
    const reg = await request(app)
      .post('/api/auth/register')
      .send({ email: 'webauthnerr@example.com', password: PASSWORD });
    const token = reg.body.data.accessToken;

    // Finish without starting
    const missingChallenge = await request(app)
      .post('/api/auth/webauthn/register/verify')
      .set('Authorization', `Bearer ${token}`)
      .send({
        response: { clientDataJSON: 'e30', attestationObject: 'oA' },
      });
    expect(missingChallenge.status).toBe(400);

    // Start registration, then verify with wrong ceremony type & bad RP / bad sig
    const regOpts = await request(app)
      .post('/api/auth/webauthn/register/options')
      .set('Authorization', `Bearer ${token}`)
      .send({});
    const { challenge, rp } = regOpts.body.data;
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const credIdBuf = crypto.randomBytes(24);
    const validAttest = buildPasskeyAttestation({
      rpId: rp.id,
      origin: 'http://localhost:5000',
      challenge,
      credIdBuf,
      publicKeyJwk: publicKey.export({ format: 'jwk' }),
    });

    // Wrong ceremony type
    const badType = await request(app)
      .post('/api/auth/webauthn/register/verify')
      .set('Authorization', `Bearer ${token}`)
      .send({
        ...validAttest,
        response: {
          ...validAttest.response,
          clientDataJSON: Buffer.from(
            JSON.stringify({ type: 'webauthn.get', challenge, origin: 'http://localhost:5000' }),
          ).toString('base64url'),
        },
      });
    expect(badType.status).toBe(400);

    // Register cleanly on fresh challenge, then test duplicate credential and bad signature
    const regOpts2 = await request(app)
      .post('/api/auth/webauthn/register/options')
      .set('Authorization', `Bearer ${token}`)
      .send({});
    const attest2 = buildPasskeyAttestation({
      rpId: rp.id,
      origin: 'http://localhost:5000',
      challenge: regOpts2.body.data.challenge,
      credIdBuf,
      publicKeyJwk: publicKey.export({ format: 'jwk' }),
    });
    expect(
      (
        await request(app)
          .post('/api/auth/webauthn/register/verify')
          .set('Authorization', `Bearer ${token}`)
          .send(attest2)
      ).status,
    ).toBe(201);

    // Duplicate credential on another user -> 409
    const other = await request(app)
      .post('/api/auth/register')
      .send({ email: 'webauthnother@example.com', password: PASSWORD });
    const otherOpts = await request(app)
      .post('/api/auth/webauthn/register/options')
      .set('Authorization', `Bearer ${other.body.data.accessToken}`)
      .send({});
    const dupAttest = buildPasskeyAttestation({
      rpId: rp.id,
      origin: 'http://localhost:5000',
      challenge: otherOpts.body.data.challenge,
      credIdBuf,
      publicKeyJwk: publicKey.export({ format: 'jwk' }),
    });
    const dupRes = await request(app)
      .post('/api/auth/webauthn/register/verify')
      .set('Authorization', `Bearer ${other.body.data.accessToken}`)
      .send(dupAttest);
    expect(dupRes.status).toBe(409);

    // Bad assertion signature -> 401
    const loginOpts = await request(app).post('/api/auth/webauthn/login/options').send({});
    const assertion = buildPasskeyAssertion({
      rpId: rp.id,
      origin: 'http://localhost:5000',
      challenge: loginOpts.body.data.publicKey.challenge,
      credId: credIdBuf.toString('base64url'),
      privateKey,
      signCount: 5,
    });
    assertion.response.signature = Buffer.from('bad-sig').toString('base64url');
    const badSig = await request(app)
      .post('/api/auth/webauthn/login/verify')
      .send({ challengeToken: loginOpts.body.data.challengeToken, ...assertion });
    expect(badSig.status).toBe(401);
    expect(badSig.body.error.code).toBe('webauthn_invalid_signature');

    // Unknown credential -> 401
    const unkOpts = await request(app).post('/api/auth/webauthn/login/options').send({});
    const unkAssertion = buildPasskeyAssertion({
      rpId: rp.id,
      origin: 'http://localhost:5000',
      challenge: unkOpts.body.data.publicKey.challenge,
      credId: 'unknown-cred-id-123456',
      privateKey,
      signCount: 1,
    });
    const unkRes = await request(app)
      .post('/api/auth/webauthn/login/verify')
      .send({ challengeToken: unkOpts.body.data.challengeToken, ...unkAssertion });
    expect(unkRes.status).toBe(401);

    // Wrong RP ID hash -> 403
    const badRpOpts = await request(app).post('/api/auth/webauthn/login/options').send({});
    const badRpAssertion = buildPasskeyAssertion({
      rpId: 'evil.example',
      origin: 'http://localhost:5000',
      challenge: badRpOpts.body.data.publicKey.challenge,
      credId: credIdBuf.toString('base64url'),
      privateKey,
      signCount: 6,
    });
    const badRpRes = await request(app)
      .post('/api/auth/webauthn/login/verify')
      .send({ challengeToken: badRpOpts.body.data.challengeToken, ...badRpAssertion });
    expect(badRpRes.status).toBe(403);
  });
});

describe('OAuth2/OIDC PKCE & outbox worker & EdDSA JWT (isolated config)', () => {
  const ORIGINAL = { ...process.env };

  afterEach(() => {
    process.env = { ...ORIGINAL };
    jest.restoreAllMocks();
    jest.resetModules();
  });

  it('completes OIDC authorization code + PKCE + id_token JWKS verification and rejects login-CSRF', async () => {
    const oidcKeys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const oidcJwk = {
      ...oidcKeys.publicKey.export({ format: 'jwk' }),
      kid: 'google-k1',
      use: 'sig',
      alg: 'RS256',
    };

    process.env.OAUTH_PROVIDERS = JSON.stringify([
      {
        id: 'google',
        clientId: 'my-client-id',
        clientSecret: 'my-client-secret',
        authorizeUrl: 'https://accounts.example/authorize',
        tokenUrl: 'https://accounts.example/token',
        jwksUri: 'https://accounts.example/jwks',
        issuer: 'https://accounts.example',
      },
    ]);
    jest.resetModules();

    const db = require('./db');
    await db.startMongo();
    try {
      await db.clearDb();
      const isolatedApp = require('../src/app');

      const providersRes = await request(isolatedApp).get('/api/auth/oauth/providers');
      expect(providersRes.status).toBe(200);
      expect(providersRes.body.data.providers).toEqual(['google']);

      const startRes = await request(isolatedApp).get('/api/auth/oauth/google/start');
      expect(startRes.status).toBe(200);
      const authUrl = new URL(startRes.body.data.authorizationUrl);
      expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256');
      const nonce = authUrl.searchParams.get('nonce');
      const state = startRes.body.data.state;
      const cookies = startRes.headers['set-cookie'].map((c) => c.split(';')[0]).join('; ');

      // Missing cookie -> login-CSRF blocked
      const noCookie = await request(isolatedApp)
        .post('/api/auth/oauth/google/callback')
        .send({ code: 'auth-code-1', state });
      expect(noCookie.status).toBe(403);

      // Mock OIDC token + JWKS endpoints
      const idToken = jwt.sign(
        { sub: 'g-12345', email: 'sso@example.com', email_verified: true, nonce },
        oidcKeys.privateKey,
        {
          algorithm: 'RS256',
          keyid: 'google-k1',
          issuer: 'https://accounts.example',
          audience: 'my-client-id',
          expiresIn: '5m',
        },
      );

      const fetchSpy = jest.spyOn(global, 'fetch').mockImplementation(async (url) => {
        if (String(url).includes('/token')) {
          return { ok: true, status: 200, json: async () => ({ access_token: 'at', id_token: idToken }) };
        }
        if (String(url).includes('/jwks')) {
          return { ok: true, status: 200, json: async () => ({ keys: [oidcJwk] }) };
        }
        throw new Error(`Unexpected URL: ${url}`);
      });

      const cbRes = await request(isolatedApp)
        .post('/api/auth/oauth/google/callback')
        .set('Cookie', cookies)
        .send({ code: 'auth-code-1', state });
      expect(cbRes.status).toBe(200);
      expect(cbRes.body.data.accessToken).toBeDefined();
      expect(cbRes.body.data.user.email).toBe('sso@example.com');

      // Passwordless SSO account rejects password login & change-password cleanly
      const pwLogin = await request(isolatedApp)
        .post('/api/auth/login')
        .send({ email: 'sso@example.com', password: PASSWORD });
      expect(pwLogin.status).toBe(401);

      const chgPw = await request(isolatedApp)
        .post('/api/auth/change-password')
        .set('Authorization', `Bearer ${cbRes.body.data.accessToken}`)
        .send({ currentPassword: PASSWORD, newPassword: 'An0ther-Str0ng-Pass!' });
      expect(chgPw.status).toBe(400);
      expect(chgPw.body.error.code).toBe('password_not_set');

      fetchSpy.mockRestore();
    } finally {
      await db.stopMongo();
    }
  });

  it('signs and verifies EdDSA (Ed25519) JWTs and exports OKP JWK', () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    process.env.JWT_ALGORITHM = 'EdDSA';
    process.env.JWT_KEY_ID = 'ed-v1';
    process.env.JWT_PRIVATE_KEY = privateKey.export({ type: 'pkcs8', format: 'pem' });
    process.env.JWT_PUBLIC_KEY = publicKey.export({ type: 'spki', format: 'pem' });

    jest.resetModules();
    const tokenUtils = require('../src/utils/token');

    const access = tokenUtils.signAccessToken({ userId: 'u-ed', sessionId: 's-ed', tokenVersion: 3 });
    const decoded = tokenUtils.verifyAccessToken(access);
    expect(decoded.sub).toBe('u-ed');
    expect(decoded.tv).toBe(3);

    const mfa = tokenUtils.signMfaToken('u-ed', 'j-ed');
    expect(tokenUtils.verifyMfaToken(mfa).jti).toBe('j-ed');

    const jwks = tokenUtils.getJwks();
    expect(jwks.keys[0]).toMatchObject({ kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', kid: 'ed-v1' });

    // Tampered signature fails verification
    const parts = access.split('.');
    parts[2] = Buffer.from('tampered').toString('base64url');
    expect(() => tokenUtils.verifyAccessToken(parts.join('.'))).toThrow(/Invalid JWT signature/);
  });

  it('processes due outbox emails and reclaims stale locks', async () => {
    process.env.SMTP_URL = 'smtp://user:pass@smtp.example.com:587';
    jest.resetModules();
    const db = require('./db');
    await db.startMongo();
    try {
      await db.clearDb();

      const EmailOutbox = require('../src/models/EmailOutbox');
      const outbox = require('../src/services/emailOutbox');
      const { encryptSecret } = require('../src/utils/crypto');

      await EmailOutbox.create({
        kind: 'verification',
        encryptedPayload: encryptSecret(
          JSON.stringify({ to: 'retry@example.com', subject: 'Hi', text: 't', html: 'h' }),
        ),
        status: 'processing',
        lockedAt: new Date(Date.now() - 5 * 60 * 1000),
        nextAttemptAt: new Date(Date.now() - 1000),
        expiresAt: new Date(Date.now() + 86400000),
      });

      const delivered = [];
      const summary = await outbox.processDue({
        deliverFn: async (p) => delivered.push(p),
      });
      expect(summary).toEqual({ processed: 1, sent: 1, failed: 0 });
      expect(delivered).toHaveLength(1);
      expect(delivered[0].to).toBe('retry@example.com');

      outbox.startWorker();
      outbox.stopWorker();
    } finally {
      await db.stopMongo();
    }
  });

  it('decodes CBOR and converts EC/RSA/Ed25519 COSE keys cleanly', () => {
    const { decodeCbor, coseToJwk } = require('../src/utils/cbor');
    const ec = coseToJwk({
      1: 2,
      3: -7,
      '-1': 1,
      '-2': Buffer.alloc(32, 1),
      '-3': Buffer.alloc(32, 2),
    });
    expect(ec.jwk.kty).toBe('EC');

    const rsa = coseToJwk({
      1: 3,
      3: -257,
      '-1': Buffer.alloc(64, 3),
      '-2': Buffer.from([1, 0, 1]),
    });
    expect(rsa.jwk.kty).toBe('RSA');

    const okp = coseToJwk({
      1: 1,
      3: -8,
      '-1': 6,
      '-2': Buffer.alloc(32, 4),
    });
    expect(okp.jwk.kty).toBe('OKP');

    expect(() => coseToJwk({ 1: 99, 3: -99 })).toThrow(/Unsupported passkey algorithm/);
    expect(() => coseToJwk(null)).toThrow(/Malformed passkey/);
    expect(() => coseToJwk({ 1: 2, 3: -7, '-1': 1 })).toThrow(/Invalid EC/);
    expect(() => coseToJwk({ 1: 3, 3: -257 })).toThrow(/Invalid RSA/);
    expect(() => coseToJwk({ 1: 1, 3: -8, '-1': 6 })).toThrow(/Invalid Ed25519/);
    expect(decodeCbor(encodeCbor({ a: [1, -2, -100, 300, 70000, 'hi'] }))).toEqual({
      a: [1, -2, -100, 300, 70000, 'hi'],
    });
    expect(decodeCbor(Buffer.from([0x84, 0xf4, 0xf5, 0xf6, 0xf7]))).toEqual([false, true, null, undefined]);
    expect(() => decodeCbor(Buffer.from([]))).toThrow(/Unexpected end/);
    expect(() => decodeCbor(Buffer.from([0x18]))).toThrow(/Truncated CBOR/);
    expect(() => decodeCbor(Buffer.from([0x5f]))).toThrow(/Unsupported CBOR/);
  });

  it('handles OAuth userinfo linking, disabled user, unverified email, and exchange failure', async () => {
    process.env.OAUTH_PROVIDERS = JSON.stringify([
      {
        id: 'github',
        clientId: 'gh-id',
        clientSecret: 'gh-sec',
        authorizeUrl: 'https://gh.example/authorize',
        tokenUrl: 'https://gh.example/token',
        userinfoUrl: 'https://gh.example/userinfo',
      },
    ]);
    jest.resetModules();

    const db = require('./db');
    await db.startMongo();
    try {
      await db.clearDb();
      const isolatedApp = require('../src/app');
      const User = require('../src/models/User');

      // Unknown provider -> 404
      expect((await request(isolatedApp).get('/api/auth/oauth/nope/start')).status).toBe(404);

      // Redirect mode -> 302
      const redir = await request(isolatedApp).get('/api/auth/oauth/github/start?redirect=true');
      expect(redir.status).toBe(302);

      // Start normal flow
      const start = await request(isolatedApp).get('/api/auth/oauth/github/start');
      const state = start.body.data.state;
      const cookies = start.headers['set-cookie'].map((c) => c.split(';')[0]).join('; ');

      // Invalid state -> 401
      const badState = await request(isolatedApp)
        .post('/api/auth/oauth/github/callback')
        .set('Cookie', cookies)
        .send({ code: 'c1', state: 'bad.jwt.token' });
      expect(badState.status).toBe(401);

      // Pre-create user with matching verified email
      await User.create({ email: 'linked@example.com', passwordHash: 'x', emailVerified: true });

      const fetchSpy = jest
        .spyOn(global, 'fetch')
        .mockResolvedValueOnce({ ok: false, status: 400, json: async () => ({}) })
        .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ access_token: 'gh-at' }) })
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          json: async () => ({ id: 'gh-1', email: 'unverified@example.com', email_verified: false }),
        })
        .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ access_token: 'gh-at' }) })
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          json: async () => ({ id: 'gh-2', email: 'linked@example.com', verified_email: true }),
        });

      // Token exchange failure -> 401
      const exchFail = await request(isolatedApp)
        .post('/api/auth/oauth/github/callback')
        .set('Cookie', cookies)
        .send({ code: 'c1', state });
      expect(exchFail.status).toBe(401);

      // Unverified email -> 403
      const unverified = await request(isolatedApp)
        .post('/api/auth/oauth/github/callback')
        .set('Cookie', cookies)
        .send({ code: 'c1', state });
      expect(unverified.status).toBe(403);

      // Links to existing verified account -> 200
      const linked = await request(isolatedApp)
        .post('/api/auth/oauth/github/callback')
        .set('Cookie', cookies)
        .send({ code: 'c1', state });
      expect(linked.status).toBe(200);
      expect(linked.body.data.user.email).toBe('linked@example.com');

      // Disabled linked account -> 403
      await User.updateOne({ email: 'linked@example.com' }, { $set: { disabled: true } });
      fetchSpy
        .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ access_token: 'gh-at' }) })
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          json: async () => ({ id: 'gh-2', email: 'linked@example.com', verified_email: true }),
        });
      const disabledRes = await request(isolatedApp)
        .post('/api/auth/oauth/github/callback')
        .set('Cookie', cookies)
        .send({ code: 'c1', state });
      expect(disabledRes.status).toBe(403);

      require('../src/services/oauthService').clearJwksCache();
      fetchSpy.mockRestore();
    } finally {
      await db.stopMongo();
    }
  });
});
