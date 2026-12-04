'use strict';

const { config } = require('./index');

const LEVELS = { error: 0, warn: 1, info: 2, debug: 3 };
const threshold = LEVELS[config.isTest ? 'error' : config.isProduction ? 'info' : 'debug'];
const REDACT_KEYS = new Set([
  'password',
  'newPassword',
  'currentPassword',
  'token',
  'refreshToken',
  'mfaToken',
  'authorization',
  'code',
  'secret',
  'pendingSecret',
  'backupCodes',
  'otpauthUrl',
  'refresh_token',
  'csrf_token',
  'smtpUrl',
  'mfaEncryptionKey',
  'privateKey',
  'clientSecret',
  'codeVerifier',
]);

function redact(value, depth = 0) {
  if (depth > 3 || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((item) => redact(item, depth + 1));
  const output = {};
  for (const [k, v] of Object.entries(value)) {
    if (REDACT_KEYS.has(k)) {
      output[k] = '[redacted]';
    } else if (v instanceof Error) {
      output[k] = { message: v.message };
    } else {
      output[k] = redact(v, depth + 1);
    }
  }
  return output;
}

function write(level, message, meta) {
  if (LEVELS[level] > threshold) return;
  const entry = { level, time: new Date().toISOString(), message, ...(redact(meta) || {}) };
  if (config.isProduction) {
    console.log(JSON.stringify(entry));
  } else {
    console.log(`[${entry.time}] ${level.toUpperCase()} ${message}`, meta ? redact(meta) : '');
  }
}

module.exports = {
  error: (message, meta) => write('error', message, meta),
  warn: (message, meta) => write('warn', message, meta),
  info: (message, meta) => write('info', message, meta),
  debug: (message, meta) => write('debug', message, meta),
};
