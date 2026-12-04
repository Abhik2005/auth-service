'use strict';

module.exports = {
  testEnvironment: 'node',
  testTimeout: 120000,
  setupFiles: ['<rootDir>/tests/env.js'],
  testMatch: ['<rootDir>/tests/**/*.test.js'],
  collectCoverageFrom: ['src/**/*.js', '!src/server.js'],
  clearMocks: true,
  coverageThreshold: {
    global: { statements: 90, branches: 78, functions: 90, lines: 92 },
  },
};
