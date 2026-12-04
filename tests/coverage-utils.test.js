'use strict';

const crypto = require('crypto');
const argon2 = require('@node-rs/argon2');
const { randomToken, hmac } = require('../src/utils/crypto');
const { burnTiming } = require('../src/utils/password');
const { signAccessToken, verifyAccessToken, verifyMfaToken } = require('../src/utils/token');
const { verifyTotp, base32Encode } = require('../src/utils/totp');
const { AppError } = require('../src/utils/AppError');
const metrics = require('../src/config/metrics');
const Session = require('../src/models/Session');

describe('crypto defaults', () => {
  it('generates a token with the default length', () => {
    expect(randomToken()).toMatch(/^[A-Za-z0-9_-]{40,}$/);
  });

  it('uses the configured pepper by default', () => {
    expect(hmac('value')).toHaveLength(64);
  });
});

describe('password timing burn', () => {
  afterEach(() => jest.restoreAllMocks());

  it('handles a missing password', async () => {
    await expect(burnTiming()).resolves.toBeUndefined();
  });

  it('swallows verification errors', async () => {
    jest.spyOn(argon2, 'verify').mockRejectedValueOnce(new Error('bad hash'));
    await expect(burnTiming('whatever')).resolves.toBeUndefined();
  });
});

describe('mfa token validation', () => {
  it('rejects an access token presented as an mfa token', () => {
    const access = signAccessToken({ userId: 'u1', sessionId: 's1' });
    expect(() => verifyMfaToken(access)).toThrow('Malformed mfa token');
  });

  it('rejects an mfa token without a subject', () => {
    const jwt = require('jsonwebtoken');
    const { config } = require('../src/config');
    const token = jwt.sign({ typ: 'mfa' }, config.jwt.secret, {
      issuer: config.jwt.issuer,
      audience: config.jwt.audience,
    });
    expect(() => verifyMfaToken(token)).toThrow('Malformed mfa token');
  });

  it('accepts a well-formed access token', () => {
    const payload = verifyAccessToken(signAccessToken({ userId: 'u9', sessionId: 's9' }));
    expect(payload.sub).toBe('u9');
  });
});

describe('totp length mismatch', () => {
  it('returns false when the candidate length differs from the computed code', () => {
    const secret = base32Encode(Buffer.from('12345678901234567890'));
    expect(verifyTotp(secret, '12345678')).toBe(false);
  });
});

describe('AppError defaults', () => {
  it('applies default messages and codes', () => {
    expect(AppError.badRequest()).toMatchObject({ status: 400, message: 'Bad request', code: 'bad_request' });
    expect(AppError.conflict()).toMatchObject({ status: 409, message: 'Conflict', code: 'conflict' });
  });
});

describe('metrics without labels', () => {
  beforeEach(() => metrics.reset());

  it('renders label-less counters and histograms', () => {
    metrics.inc('plain_total');
    metrics.observe('plain_hist', undefined, 0.02);
    const out = metrics.render();
    expect(out).toContain('# TYPE plain_total counter');
    expect(out).toContain('plain_total 1');
    expect(out).toContain('plain_hist{le="0.025"} 1');
    expect(out).toContain('plain_hist_sum 0.02');
    expect(out).toContain('plain_hist_count 1');
  });

  it('drops null/undefined label values and escapes backslashes', () => {
    metrics.inc('esc_total', { skip: undefined, keep: null, path: 'a\\b' });
    const out = metrics.render();
    expect(out).toContain('esc_total{path="a\\\\b"} 1');
    expect(out).not.toContain('skip=');
  });
});

describe('model virtuals', () => {
  it('reports session grace state', () => {
    expect(new Session({}).isWithinGrace()).toBe(false);
    expect(new Session({ rotatedAt: new Date() }).isWithinGrace()).toBe(true);
    expect(new Session({ rotatedAt: new Date(Date.now() - 600_000) }).isWithinGrace()).toBe(false);
  });
});

describe('crypto helper edge cases', () => {
  it('produces distinct hmacs for different keys', () => {
    expect(hmac('x', 'key-a')).not.toBe(hmac('x', 'key-b'));
  });

  it('creates random tokens of the requested size', () => {
    expect(randomToken(8).length).toBeLessThan(randomToken(64).length);
  });

  it('exposes a valid sha256 digest length', () => {
    expect(crypto.createHash('sha256').update('x').digest('hex')).toHaveLength(64);
  });
});
