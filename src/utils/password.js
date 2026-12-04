'use strict';

const argon2 = require('@node-rs/argon2');
const { config } = require('../config');

const options = {
  algorithm: argon2.Algorithm.Argon2id,
  memoryCost: config.argon2.memoryCost,
  timeCost: config.argon2.timeCost,
  parallelism: config.argon2.parallelism,
};

function hashPassword(password) {
  return argon2.hash(password, options);
}

function verifyPassword(hash, password) {
  return argon2.verify(hash, password);
}

const DUMMY_HASH = argon2.hashSync('dummy-password-for-timing-safety', options);

async function burnTiming(password) {
  try {
    await argon2.verify(DUMMY_HASH, password || 'dummy');
  } catch {
    /* ignore */
  }
}

module.exports = { hashPassword, verifyPassword, burnTiming };
