'use strict';

const { editDistance, misspeltVariables } = require('../src/config/envGuard');

describe('editDistance', () => {
  it('computes exact distances', () => {
    expect(editDistance('abc', 'abc', 5)).toBe(0);
    expect(editDistance('abc', 'abd', 5)).toBe(1);
    expect(editDistance('kitten', 'sitting', 5)).toBe(3);
  });

  it('counts an adjacent transposition as one edit', () => {
    expect(editDistance('JWT_SECRET', 'JWT_SECERT', 5)).toBe(1);
    expect(editDistance('abcd', 'abdc', 5)).toBe(1);
  });

  it('returns more than the limit once the limit is exceeded', () => {
    expect(editDistance('abc', 'xyz', 1)).toBeGreaterThan(1);
    expect(editDistance('short', 'a-much-longer-name', 1)).toBeGreaterThan(1);
  });

  it('is symmetric', () => {
    expect(editDistance('JWT_ISSUER', 'JWT_ISUER', 3)).toBe(editDistance('JWT_ISUER', 'JWT_ISSUER', 3));
  });
});

describe('misspeltVariables', () => {
  const known = ['JWT_SECRET', 'JWT_ACCESS_TTL', 'REDIS_URL', 'MONGODB_URI', 'APP_URL'];

  it('accepts every known name', () => {
    expect(misspeltVariables(Object.fromEntries(known.map((k) => [k, 'x'])), known)).toEqual([]);
  });

  it('flags single-character and transposition typos', () => {
    expect(misspeltVariables({ JWT_SECERT: 'x' }, known)).toEqual(['JWT_SECERT']);
    expect(misspeltVariables({ JWT_SECRETT: 'x' }, known)).toEqual(['JWT_SECRETT']);
    expect(misspeltVariables({ REDIS_URLL: 'x' }, known)).toEqual(['REDIS_URLL']);
  });

  it('flags a redundant unit suffix on a real setting', () => {
    expect(misspeltVariables({ JWT_ACCESS_TTL_MS: '60' }, known)).toEqual(['JWT_ACCESS_TTL_MS']);
    expect(misspeltVariables({ JWT_ACCESS_TTL_SECONDS: '60' }, known)).toEqual(['JWT_ACCESS_TTL_SECONDS']);
  });

  it('ignores orchestrator-injected variables that share a prefix', () => {
    const injected = {
      REDIS_PORT: 'tcp://10.0.0.5:6379',
      REDIS_SERVICE_HOST: '10.0.0.5',
      REDIS_SERVICE_PORT: '6379',
      MONGODB_PORT: 'tcp://10.0.0.6:27017',
      APP_MODE: 'web',
      JWT_SIGNING_KEY_FILE: '/var/run/secrets/jwt',
      APP_URL_EXTRA: 'nope',
    };
    expect(misspeltVariables(injected, known)).toEqual([]);
  });

  it('ignores unrelated environment variables', () => {
    expect(misspeltVariables({ PATH: '/usr/bin', HOME: '/root', npm_config_cache: '/tmp' }, known)).toEqual(
      [],
    );
  });
});
