'use strict';

const path = require('path');
const crypto = require('crypto');
const Joi = require('joi');
const { misspeltVariables } = require('./envGuard');

if (process.env.NODE_ENV !== 'test' && !process.env.JEST_WORKER_ID) {
  require('dotenv').config({ path: path.resolve(__dirname, '../../.env') });
}

const boolean = Joi.boolean().truthy('true', '1', 'yes', 'on').falsy('false', '0', 'no', 'off');

const schema = Joi.object({
  NODE_ENV: Joi.string().valid('development', 'test', 'production').default('development'),
  PORT: Joi.number().integer().min(1).max(65535).default(5000),
  MONGODB_URI: Joi.string()
    .pattern(/^mongodb(\+srv)?:\/\/.+/)
    .required(),
  REDIS_URL: Joi.string().allow('').default(''),
  REPLICA_COUNT: Joi.number().integer().min(1).max(1000).default(1),
  JWT_SECRET: Joi.string().min(32).required(),
  JWT_ALGORITHM: Joi.string().valid('HS256', 'RS256', 'ES256', 'EdDSA').default('HS256'),
  JWT_PRIVATE_KEY: Joi.string().allow('').default(''),
  JWT_PUBLIC_KEY: Joi.string().allow('').default(''),
  JWT_KEY_ID: Joi.string().max(64).default('default'),
  JWT_ADDITIONAL_PUBLIC_KEYS: Joi.string().allow('').default(''),
  JWT_ACCESS_TTL: Joi.string()
    .pattern(/^\d+[smhd]$/)
    .default('15m'),
  JWT_REFRESH_TTL_DAYS: Joi.number().integer().min(1).max(90).default(7),
  SESSION_ABSOLUTE_TTL_DAYS: Joi.number().integer().min(1).max(365).default(30),
  JWT_ISSUER: Joi.string().default('auth-service'),
  JWT_AUDIENCE: Joi.string().default('auth-service-clients'),
  JWT_MFA_TTL: Joi.string()
    .pattern(/^\d+[smhd]$/)
    .default('5m'),
  TOKEN_PEPPER: Joi.string().min(16).required(),
  MFA_ENCRYPTION_KEY: Joi.string().allow('').default(''),
  CORS_ORIGINS: Joi.string().allow('').default(''),
  TRUST_PROXY: boolean.default(false),
  BODY_LIMIT: Joi.string().default('100kb'),
  REQUIRE_EMAIL_VERIFICATION: boolean,
  RATE_LIMIT_ENABLED: boolean.default(true),
  LOGIN_MAX_ATTEMPTS: Joi.number().integer().min(1).max(50).default(5),
  LOGIN_LOCK_MINUTES: Joi.number().integer().min(1).max(1440).default(15),
  REAUTH_MAX_ATTEMPTS: Joi.number().integer().min(1).max(50).default(5),
  MAX_SESSIONS_PER_USER: Joi.number().integer().min(1).max(200).default(10),
  REFRESH_GRACE_SECONDS: Joi.number().integer().min(0).max(120).default(10),
  SESSION_CACHE_TTL_SECONDS: Joi.number().integer().min(0).max(300).default(30),
  ARGON2_MEMORY_COST: Joi.number().integer().min(8192).max(1048576).default(19456),
  ARGON2_TIME_COST: Joi.number().integer().min(2).max(10).default(2),
  ARGON2_PARALLELISM: Joi.number().integer().min(1).max(8).default(1),
  SMTP_URL: Joi.string().allow('').default(''),
  MAIL_FROM: Joi.string().default('Auth Service <no-reply@auth.local>'),
  APP_URL: Joi.string().uri().default('http://localhost:5000'),
  COOKIE_DOMAIN: Joi.string().allow('').default(''),
  EMAIL_VERIFICATION_TTL_HOURS: Joi.number().integer().min(1).max(168).default(24),
  PASSWORD_RESET_TTL_MINUTES: Joi.number().integer().min(5).max(1440).default(60),
  EMAIL_OUTBOX_MAX_ATTEMPTS: Joi.number().integer().min(1).max(20).default(5),
  EMAIL_OUTBOX_POLL_MS: Joi.number().integer().min(500).max(300000).default(5000),
  EMAIL_OUTBOX_TTL_DAYS: Joi.number().integer().min(1).max(90).default(7),
  METRICS_ENABLED: boolean.default(true),
  METRICS_TOKEN: Joi.string().allow('').default(''),
  LOG_REQUESTS: boolean.default(true),
  BREACH_CHECK_ENABLED: boolean,
  AUDIT_LOG_TTL_DAYS: Joi.number().integer().min(1).max(3650).default(90),
  OAUTH_PROVIDERS: Joi.string().allow('').default(''),
  WEBAUTHN_RP_ID: Joi.string().allow('').default(''),
  WEBAUTHN_RP_NAME: Joi.string().max(128).default('Auth Service'),
  WEBAUTHN_ORIGINS: Joi.string().allow('').default(''),
}).unknown(true);

const { value: env, error } = schema.validate(process.env, { abortEarly: false, convert: true });

if (error) {
  const details = error.details.map((detail) => detail.message).join('; ');
  throw new Error(`Invalid environment configuration: ${details}`);
}

// `unknown(true)` is required because the whole process environment is
// validated, but it would otherwise let a misspelt application variable be
// ignored silently and fall back to a default. In production a variable that
// belongs to a namespace this service owns but is not in the schema is treated
// as a fatal typo. Outside production it is only warned about, because build
// and CI environments carry unrelated variables in the same namespaces.
const KNOWN_KEYS = Object.keys(schema.describe().keys);
const unknownKeys = misspeltVariables(process.env, KNOWN_KEYS);

if (unknownKeys.length > 0) {
  const message = `unknown or misspelt variables ${unknownKeys.sort().join(', ')}`;
  if (env.NODE_ENV === 'production') {
    throw new Error(`Invalid environment configuration: ${message}`);
  }
  console.warn(`[config] ignoring ${message}`);
}

const TTL_UNIT_MS = { s: 1000, m: 60 * 1000, h: 60 * 60 * 1000, d: 24 * 60 * 60 * 1000 };

function parseTtlMs(value) {
  const match = /^(\d+)([smhd])$/.exec(String(value));
  if (!match) throw new Error(`Invalid environment configuration: cannot parse TTL "${value}"`);
  return Number(match[1]) * TTL_UNIT_MS[match[2]];
}

const defaultRequireEmailVerification =
  env.REQUIRE_EMAIL_VERIFICATION === undefined
    ? env.NODE_ENV === 'production'
    : env.REQUIRE_EMAIL_VERIFICATION;

function assertEntropy(name, value) {
  if (new Set(value).size < 10) {
    throw new Error(
      `Invalid environment configuration: ${name} must be a high-entropy secret, not a repeated pattern`,
    );
  }
}

if (env.MFA_ENCRYPTION_KEY && env.MFA_ENCRYPTION_KEY.length < 32) {
  throw new Error(
    'Invalid environment configuration: MFA_ENCRYPTION_KEY must be at least 32 characters when set',
  );
}

function normalizePem(value) {
  return String(value || '')
    .replace(/\\n/g, '\n')
    .trim();
}

const jwtPrivateKey = normalizePem(env.JWT_PRIVATE_KEY);
const jwtPublicKey = normalizePem(env.JWT_PUBLIC_KEY);

const KEY_TYPE_BY_ALG = {
  RS256: 'rsa',
  ES256: 'ec',
  EdDSA: 'ed25519',
};

if (env.JWT_ALGORITHM !== 'HS256') {
  if (!jwtPrivateKey || !jwtPublicKey) {
    throw new Error(
      `Invalid environment configuration: JWT_PRIVATE_KEY and JWT_PUBLIC_KEY are required when JWT_ALGORITHM is ${env.JWT_ALGORITHM}`,
    );
  }
  try {
    const priv = crypto.createPrivateKey(jwtPrivateKey);
    const pub = crypto.createPublicKey(jwtPublicKey);
    const expectedType = KEY_TYPE_BY_ALG[env.JWT_ALGORITHM];
    if (priv.asymmetricKeyType !== expectedType || pub.asymmetricKeyType !== expectedType) {
      throw new Error(`expected ${expectedType} keys for ${env.JWT_ALGORITHM}`);
    }
  } catch (err) {
    throw new Error(`Invalid environment configuration: invalid asymmetric JWT key (${err.message})`, {
      cause: err,
    });
  }
}

const additionalPublicKeys = [];
if (env.JWT_ADDITIONAL_PUBLIC_KEYS.trim()) {
  let parsed;
  try {
    parsed = JSON.parse(env.JWT_ADDITIONAL_PUBLIC_KEYS);
  } catch (err) {
    throw new Error(
      `Invalid environment configuration: JWT_ADDITIONAL_PUBLIC_KEYS must be valid JSON (${err.message})`,
      {
        cause: err,
      },
    );
  }
  if (!Array.isArray(parsed)) {
    throw new Error('Invalid environment configuration: JWT_ADDITIONAL_PUBLIC_KEYS must be a JSON array');
  }
  const seenKids = new Set(env.JWT_ALGORITHM !== 'HS256' ? [env.JWT_KEY_ID] : []);
  for (const entry of parsed) {
    if (!entry || typeof entry !== 'object') {
      throw new Error(
        'Invalid environment configuration: JWT_ADDITIONAL_PUBLIC_KEYS entries must be objects',
      );
    }
    const kid = String(entry.kid || '').trim();
    const alg = String(entry.alg || (env.JWT_ALGORITHM === 'HS256' ? 'RS256' : env.JWT_ALGORITHM));
    const pem = normalizePem(entry.publicKey);
    if (!kid || kid.length > 64 || !pem || !KEY_TYPE_BY_ALG[alg]) {
      throw new Error(
        'Invalid environment configuration: each JWT_ADDITIONAL_PUBLIC_KEYS entry requires kid, publicKey, and alg (RS256, ES256, or EdDSA)',
      );
    }
    if (seenKids.has(kid)) {
      throw new Error(`Invalid environment configuration: duplicate JWT key id "${kid}"`);
    }
    seenKids.add(kid);
    try {
      const pub = crypto.createPublicKey(pem);
      const expectedType = KEY_TYPE_BY_ALG[alg];
      if (pub.asymmetricKeyType !== expectedType) {
        throw new Error(`expected ${expectedType} key for ${alg}`);
      }
    } catch (err) {
      throw new Error(
        `Invalid environment configuration: invalid additional public key "${kid}" (${err.message})`,
        { cause: err },
      );
    }
    additionalPublicKeys.push(Object.freeze({ kid, alg, publicKey: pem }));
  }
}

const oauthProviders = {};
if (env.OAUTH_PROVIDERS.trim()) {
  let parsed;
  try {
    parsed = JSON.parse(env.OAUTH_PROVIDERS);
  } catch (err) {
    throw new Error(
      `Invalid environment configuration: OAUTH_PROVIDERS must be valid JSON (${err.message})`,
      {
        cause: err,
      },
    );
  }
  if (!Array.isArray(parsed)) {
    throw new Error('Invalid environment configuration: OAUTH_PROVIDERS must be a JSON array');
  }
  for (const entry of parsed) {
    const id = String(entry?.id || '')
      .trim()
      .toLowerCase();
    if (!id || !/^[a-z0-9_-]{1,32}$/.test(id)) {
      throw new Error('Invalid environment configuration: OAUTH_PROVIDERS entry has invalid id');
    }
    if (!entry.clientId || !entry.clientSecret || !entry.authorizeUrl || !entry.tokenUrl) {
      throw new Error(
        `Invalid environment configuration: OAUTH_PROVIDERS "${id}" requires clientId, clientSecret, authorizeUrl, and tokenUrl`,
      );
    }
    if (!entry.userinfoUrl && !entry.jwksUri) {
      throw new Error(
        `Invalid environment configuration: OAUTH_PROVIDERS "${id}" requires userinfoUrl or jwksUri`,
      );
    }
    oauthProviders[id] = Object.freeze({
      id,
      clientId: String(entry.clientId),
      clientSecret: String(entry.clientSecret),
      authorizeUrl: String(entry.authorizeUrl),
      tokenUrl: String(entry.tokenUrl),
      userinfoUrl: entry.userinfoUrl ? String(entry.userinfoUrl) : '',
      jwksUri: entry.jwksUri ? String(entry.jwksUri) : '',
      issuer: entry.issuer ? String(entry.issuer) : '',
      redirectUri: entry.redirectUri ? String(entry.redirectUri) : '',
      scopes: Array.isArray(entry.scopes) ? entry.scopes.map(String) : ['openid', 'email', 'profile'],
    });
  }
}

const appOrigin = new URL(env.APP_URL).origin;
const parsedCorsOrigins = env.CORS_ORIGINS.split(',')
  .map((origin) => origin.trim())
  .filter(Boolean);
const webauthnOrigins = (env.WEBAUTHN_ORIGINS || '')
  .split(',')
  .map((o) => o.trim().replace(/\/$/, ''))
  .filter(Boolean);
const resolvedWebauthnOrigins =
  webauthnOrigins.length > 0 ? webauthnOrigins : Array.from(new Set([...parsedCorsOrigins, appOrigin]));
const resolvedRpId = env.WEBAUTHN_RP_ID.trim() || new URL(env.APP_URL).hostname;

if (env.NODE_ENV === 'production') {
  if (/change-this|your-super-secret|placeholder|replace-me/i.test(env.JWT_SECRET)) {
    throw new Error(
      'Invalid environment configuration: JWT_SECRET must be replaced before running in production',
    );
  }
  if (/change-this|your-super-secret|placeholder|replace-me/i.test(env.TOKEN_PEPPER)) {
    throw new Error(
      'Invalid environment configuration: TOKEN_PEPPER must be replaced before running in production',
    );
  }
  assertEntropy('JWT_SECRET', env.JWT_SECRET);
  assertEntropy('TOKEN_PEPPER', env.TOKEN_PEPPER);
  if (env.MFA_ENCRYPTION_KEY) {
    if (/change-this|your-super-secret|placeholder|replace-me/i.test(env.MFA_ENCRYPTION_KEY)) {
      throw new Error(
        'Invalid environment configuration: MFA_ENCRYPTION_KEY must be replaced before running in production',
      );
    }
    assertEntropy('MFA_ENCRYPTION_KEY', env.MFA_ENCRYPTION_KEY);
  }
  if (env.CORS_ORIGINS.trim() === '') {
    throw new Error('Invalid environment configuration: CORS_ORIGINS must be configured in production');
  }
  if (defaultRequireEmailVerification) {
    if (!env.SMTP_URL) {
      throw new Error(
        'Invalid environment configuration: SMTP_URL is required when email verification is enabled in production',
      );
    }
    if (!/^https:\/\//i.test(env.APP_URL)) {
      throw new Error(
        'Invalid environment configuration: APP_URL must use https when email verification is enabled in production',
      );
    }
  }

  // The failure counter behind login, MFA and re-auth throttling only leaves the
  // process when a Redis backend is configured. With more than one replica the
  // per-process counters would multiply the effective attempt budget, so a
  // multi-replica deployment must share the counter.
  if (env.REPLICA_COUNT > 1 && !env.REDIS_URL) {
    throw new Error(
      'Invalid environment configuration: REDIS_URL is required when REPLICA_COUNT is greater than 1, otherwise lockout counters are not shared between instances',
    );
  }
}

const breachCheckDefault =
  env.BREACH_CHECK_ENABLED === undefined ? env.NODE_ENV !== 'test' : env.BREACH_CHECK_ENABLED;

const config = Object.freeze({
  env: env.NODE_ENV,
  isProduction: env.NODE_ENV === 'production',
  isTest: env.NODE_ENV === 'test',
  port: env.PORT,
  bodyLimit: env.BODY_LIMIT,
  trustProxy: env.TRUST_PROXY,
  mongoUri: env.MONGODB_URI,
  redisUrl: env.REDIS_URL,
  replicaCount: env.REPLICA_COUNT,
  corsOrigins: env.CORS_ORIGINS.split(',')
    .map((origin) => origin.trim())
    .filter(Boolean),
  cookieDomain: env.COOKIE_DOMAIN || null,
  appUrl: env.APP_URL.replace(/\/$/, ''),
  jwt: Object.freeze({
    secret: env.JWT_SECRET,
    algorithm: env.JWT_ALGORITHM,
    privateKey: jwtPrivateKey,
    publicKey: jwtPublicKey,
    keyId: env.JWT_KEY_ID,
    additionalPublicKeys: Object.freeze(additionalPublicKeys),
    accessTtl: env.JWT_ACCESS_TTL,
    refreshTtlMs: env.JWT_REFRESH_TTL_DAYS * 24 * 60 * 60 * 1000,
    issuer: env.JWT_ISSUER,
    audience: env.JWT_AUDIENCE,
    mfaTtl: env.JWT_MFA_TTL,
    mfaTtlMs: parseTtlMs(env.JWT_MFA_TTL),
  }),
  tokenPepper: env.TOKEN_PEPPER,
  mfaEncryptionKey: env.MFA_ENCRYPTION_KEY,
  security: Object.freeze({
    requireEmailVerificationDefault: defaultRequireEmailVerification,
    loginMaxAttempts: env.LOGIN_MAX_ATTEMPTS,
    loginLockMs: env.LOGIN_LOCK_MINUTES * 60 * 1000,
    reauthMaxAttempts: env.REAUTH_MAX_ATTEMPTS,
    emailVerificationTtlMs: env.EMAIL_VERIFICATION_TTL_HOURS * 60 * 60 * 1000,
    passwordResetTtlMs: env.PASSWORD_RESET_TTL_MINUTES * 60 * 1000,
    maxSessionsPerUser: env.MAX_SESSIONS_PER_USER,
    refreshGraceMs: env.REFRESH_GRACE_SECONDS * 1000,
    sessionCacheTtlMs: env.SESSION_CACHE_TTL_SECONDS * 1000,
    sessionAbsoluteTtlMs: env.SESSION_ABSOLUTE_TTL_DAYS * 24 * 60 * 60 * 1000,
  }),
  rateLimit: Object.freeze({ enabled: env.RATE_LIMIT_ENABLED }),
  argon2: Object.freeze({
    memoryCost: env.ARGON2_MEMORY_COST,
    timeCost: env.ARGON2_TIME_COST,
    parallelism: env.ARGON2_PARALLELISM,
  }),
  mail: Object.freeze({
    smtpUrl: env.SMTP_URL,
    from: env.MAIL_FROM,
    outboxMaxAttempts: env.EMAIL_OUTBOX_MAX_ATTEMPTS,
    outboxPollMs: env.EMAIL_OUTBOX_POLL_MS,
    outboxTtlDays: env.EMAIL_OUTBOX_TTL_DAYS,
  }),
  observability: Object.freeze({
    metrics: env.METRICS_ENABLED,
    metricsToken: env.METRICS_TOKEN,
    logRequests: env.LOG_REQUESTS,
    auditLogTtlDays: env.AUDIT_LOG_TTL_DAYS,
  }),
  breachCheck: breachCheckDefault,
  oauth: Object.freeze({
    providers: Object.freeze(oauthProviders),
  }),
  webauthn: Object.freeze({
    rpId: resolvedRpId,
    rpName: env.WEBAUTHN_RP_NAME,
    origins: Object.freeze(resolvedWebauthnOrigins),
  }),
});

const TRUTHY = new Set(['true', '1', 'yes', 'on']);

function requiresEmailVerification() {
  const raw = process.env.REQUIRE_EMAIL_VERIFICATION;
  if (raw !== undefined && raw !== '') {
    return TRUTHY.has(String(raw).trim().toLowerCase());
  }
  return config.security.requireEmailVerificationDefault;
}

module.exports = { config, requiresEmailVerification };
