'use strict';

const request = require('supertest');
const app = require('../src/app');

describe('Vault Ledger frontend serving & route-scoped CSP', () => {
  it('serves index.html at / with UI Content-Security-Policy', async () => {
    const res = await request(app).get('/');
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toMatch(/text\/html/i);
    expect(res.text).toContain('<title>Auth Service · Vault Ledger</title>');
    expect(res.headers['content-security-policy']).toContain("default-src 'self'");
    expect(res.headers['content-security-policy']).toContain("script-src 'self'");
    expect(res.headers['content-security-policy']).toContain("frame-ancestors 'none'");
  });

  it('serves CSS tokens and ES module script under /assets/', async () => {
    const css = await request(app).get('/assets/css/tokens.css');
    expect(css.status).toBe(200);
    expect(css.text).toContain('--color-accent');

    const js = await request(app).get('/assets/js/app.js');
    expect(js.status).toBe(200);
    expect(js.headers['content-type']).toMatch(/javascript/i);
  });

  it('preserves strict default-src none CSP on /api/* endpoints', async () => {
    const res = await request(app).get('/api/health/live');
    expect(res.status).toBe(200);
    expect(res.headers['content-security-policy']).toContain("default-src 'none'");
  });

  it('returns structured 404 for unknown UI paths', async () => {
    const res = await request(app).get('/unknown-ui-page');
    expect(res.status).toBe(404);
    expect(res.body.error.code).toBe('not_found');
  });
});
