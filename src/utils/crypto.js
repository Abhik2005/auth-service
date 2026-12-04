'use strict';

const crypto = require('crypto');
const { config } = require('../config');

const SECRET_PREFIX = 'enc:v1:';

function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function hmac(token, key = config.tokenPepper) {
  return crypto.createHmac('sha256', key).update(String(token)).digest('hex');
}

function timingSafeEqual(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function deriveMfaKey() {
  const ikm = Buffer.from(config.mfaEncryptionKey || config.tokenPepper, 'utf8');
  return Buffer.from(
    crypto.hkdfSync('sha256', ikm, Buffer.alloc(0), Buffer.from('auth-service:mfa-secret:v1'), 32),
  );
}

/**
 * Encrypts a sensitive reversible secret (such as a TOTP seed) with
 * AES-256-GCM before persisting it.
 */
function encryptSecret(plaintext) {
  if (!plaintext) return plaintext;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', deriveMfaKey(), iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${SECRET_PREFIX}${iv.toString('base64url')}:${tag.toString('base64url')}:${encrypted.toString('base64url')}`;
}

/**
 * Decrypts a secret produced by `encryptSecret`. Unprefixed values are returned
 * unchanged so legacy unencrypted records remain readable until re-encrypted.
 */
function decryptSecret(stored) {
  if (!stored) return null;
  const value = String(stored);
  if (!value.startsWith(SECRET_PREFIX)) return value;

  const parts = value.slice(SECRET_PREFIX.length).split(':');
  if (parts.length !== 3) {
    throw new Error('Malformed encrypted secret');
  }
  const [ivB64, tagB64, ctB64] = parts;
  const decipher = crypto.createDecipheriv('aes-256-gcm', deriveMfaKey(), Buffer.from(ivB64, 'base64url'));
  decipher.setAuthTag(Buffer.from(tagB64, 'base64url'));
  const plain = Buffer.concat([decipher.update(Buffer.from(ctB64, 'base64url')), decipher.final()]);
  return plain.toString('utf8');
}

module.exports = { randomToken, hmac, timingSafeEqual, encryptSecret, decryptSecret };
