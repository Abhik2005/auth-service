'use strict';

const request = require('supertest');
const { startMongo, stopMongo, clearDb } = require('./db');

jest.setTimeout(120000);

let app;

beforeAll(async () => {
  await startMongo();
  app = require('../src/app');
});

afterAll(async () => {
  await stopMongo();
});

afterEach(async () => {
  await clearDb();
});

const VALID_PASSWORD = 'Str0ng-Passw0rd!';

function agent() {
  return request(app);
}

async function registerUser(overrides = {}) {
  const email = overrides.email || `user${Date.now()}${Math.random().toString(16).slice(2)}@example.com`;
  const password = overrides.password || VALID_PASSWORD;
  const res = await agent().post('/api/auth/register').send({ email, password });
  return { res, email, password };
}

module.exports = { agent, registerUser, VALID_PASSWORD, getApp: () => app };
