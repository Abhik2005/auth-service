'use strict';

const crypto = require('crypto');
const {
  base32Encode,
  base32Decode,
  generateSecret,
  hotp,
  totp,
  verifyTotp,
  otpauthUrl,
  generateBackupCodes,
} = require('../src/utils/totp');
const { hmac, randomToken, timingSafeEqual } = require('../src/utils/crypto');
const { signAccessToken, verifyAccessToken, signMfaToken, verifyMfaToken } = require('../src/utils/token');
const metrics = require('../src/config/metrics');

describe('base32', () => {
  it('round-trips arbitrary buffers', () => {
    const buf = crypto.randomBytes(32);
    expect(base32Decode(base32Encode(buf)).equals(buf)).toBe(true);
  });

  it('rejects invalid characters', () => {
    expect(() => base32Decode('!!!!')).toThrow('Invalid base32 character');
  });

  it('generates recoverable secrets', () => {
    const secret = generateSecret();
    expect(secret).toMatch(/^[A-Z2-7]+$/);
    expect(base32Decode(secret).length).toBe(20);
  });
});

describe('TOTP (RFC 6238 test vectors, SHA1/6 digits)', () => {
  const secret = base32Encode(Buffer.from('12345678901234567890'));

  it('matches the published HOTP vectors', () => {
    expect(hotp(secret, 0)).toBe('755224');
    expect(hotp(secret, 1)).toBe('287082');
    expect(hotp(secret, 2)).toBe('359152');
  });

  it('matches the published TOTP vector at t=59s', () => {
    expect(totp(secret, { time: 59_000 })).toBe('287082');
  });

  it('verifies within the allowed window and rejects outside it', () => {
    const now = 1_700_000_000_000;
    const code = totp(secret, { time: now });
    expect(verifyTotp(secret, code, { time: now })).toBe(true);
    expect(verifyTotp(secret, code, { time: now + 30_000 })).toBe(true);
    expect(verifyTotp(secret, code, { time: now + 300_000 })).toBe(false);
  });

  it('rejects malformed codes and wrong lengths', () => {
    expect(verifyTotp(secret, 'abcdef')).toBe(false);
    expect(verifyTotp(secret, '12345')).toBe(false);
    expect(verifyTotp(secret, '')).toBe(false);
  });

  it('builds a valid otpauth url', () => {
    const url = new URL(otpauthUrl({ secret, label: 'a@b.com', issuer: 'auth-service' }));
    expect(url.protocol).toBe('otpauth:');
    expect(url.searchParams.get('secret')).toBe(secret);
    expect(url.searchParams.get('period')).toBe('30');
  });

  it('generates well-formed backup codes', () => {
    const codes = generateBackupCodes(4);
    expect(codes).toHaveLength(4);
    for (const code of codes) expect(code).toMatch(/^[0-9A-F]{5}-[0-9A-F]{5}-[0-9A-F]{5}$/);
    expect(new Set(codes).size).toBe(codes.length);
  });
});

describe('crypto utils', () => {
  it('creates url-safe random tokens', () => {
    const token = randomToken(16);
    expect(token).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(randomToken(16)).not.toBe(token);
  });

  it('hashes deterministically per pepper', () => {
    expect(hmac('abc')).toBe(hmac('abc'));
    expect(hmac('abc', 'pepper-one')).not.toBe(hmac('abc', 'pepper-two'));
  });

  it('compares safely', () => {
    expect(timingSafeEqual('abc', 'abc')).toBe(true);
    expect(timingSafeEqual('abc', 'abd')).toBe(false);
    expect(timingSafeEqual('abc', 'abcd')).toBe(false);
  });
});

describe('token utils', () => {
  it('round-trips an access token', () => {
    const token = signAccessToken({ userId: 'u1', sessionId: 's1' });
    const payload = verifyAccessToken(token);
    expect(payload.sub).toBe('u1');
    expect(payload.sid).toBe('s1');
    expect(payload.typ).toBe('access');
  });

  it('rejects a token signed with the wrong key', () => {
    const jwt = require('jsonwebtoken');
    const forged = jwt.sign({ typ: 'access', sid: 's1' }, 'a-different-secret-at-least-32-characters', {
      subject: 'u1',
      issuer: 'auth-service',
      audience: 'auth-service-clients',
    });
    expect(() => verifyAccessToken(forged)).toThrow();
  });

  it('rejects an access token with the wrong typ', () => {
    const jwt = require('jsonwebtoken');
    const { config } = require('../src/config');
    const wrongType = jwt.sign({ typ: 'refresh', sid: 's1' }, config.jwt.secret, {
      subject: 'u1',
      issuer: config.jwt.issuer,
      audience: config.jwt.audience,
    });
    expect(() => verifyAccessToken(wrongType)).toThrow('Malformed access token');
  });

  it('round-trips an mfa token', () => {
    const token = signMfaToken('u2');
    expect(verifyMfaToken(token).sub).toBe('u2');
    expect(() => verifyAccessToken(token)).toThrow();
  });
});

describe('metrics registry', () => {
  beforeEach(() => metrics.reset());

  it('renders counters, histograms and gauges in Prometheus format', () => {
    metrics.inc('test_counter_total', { a: 'b' });
    metrics.inc('test_counter_total', { a: 'b' }, 2);
    metrics.observe('test_hist_seconds', { route: '/x' }, 0.05);
    metrics.observe('test_hist_seconds', { route: '/x' }, 3);
    metrics.setGauge('test_gauge', {}, 7);
    const out = metrics.render();
    expect(out).toContain('# TYPE test_counter_total counter');
    expect(out).toContain('test_counter_total{a="b"} 3');
    expect(out).toContain('test_hist_seconds{route="/x",le="+Inf"} 2');
    expect(out).toContain('test_hist_seconds_sum{route="/x"} 3.05');
    expect(out).toContain('test_gauge 7');
  });

  it('escapes quotes in label values', () => {
    metrics.inc('esc_total', { value: 'a"b' });
    expect(metrics.render()).toContain('esc_total{value="a\\"b"} 1');
  });
});
