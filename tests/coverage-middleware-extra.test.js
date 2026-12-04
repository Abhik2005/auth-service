'use strict';

const express = require('express');
const request = require('supertest');
const { requestContext, routeLabel } = require('../src/middleware/requestContext');
const { metricsGuard } = require('../src/middleware/metricsGuard');
const metrics = require('../src/config/metrics');

function makeApp() {
  const app = express();
  app.use(requestContext);
  app.get('/api/things/:id', (req, res) => res.json({ route: routeLabel(req) }));
  app.use((err, _req, res, _next) => res.status(err.status || 500).json({ code: err.code }));
  return app;
}

describe('requestContext label bounding', () => {
  beforeEach(() => metrics.reset());

  it('replaces object identifiers with a placeholder', async () => {
    const res = await request(makeApp()).get('/api/things/0123456789abcdef01234567');
    expect(res.body.route).toBe('/api/things/:id');
  });

  it('collapses unmatched paths to /other', async () => {
    const app = express();
    app.use(requestContext);
    app.get('/nope', (req, res) => res.json({ route: routeLabel(req) }));
    const res = await request(app).get('/nope');
    expect(res.body.route).toBe('/other');
  });

  it('does not create a metric series per random path', async () => {
    const app = express();
    app.use(requestContext);
    app.get('/api/not-found', (_req, res) => res.status(404).json({}));
    for (let i = 0; i < 20; i += 1) {
      await request(app).get(`/api/not-found?probe=${i}-${Math.random()}`);
    }
    const rendered = metrics.render();
    const series = rendered
      .split('\n')
      .filter((line) => line.startsWith('http_requests_total') && line.includes('/api/not-found'));
    expect(series.length).toBe(1);
  });

  it('caps total metric series under a flood', () => {
    metrics.reset();
    for (let i = 0; i < 5000; i += 1) metrics.inc('flood_total', { route: `/api/x${i}` });
    const lines = metrics
      .render()
      .split('\n')
      .filter((l) => l.startsWith('flood_total'));
    expect(lines.length).toBeLessThanOrEqual(2000);
  });

  it('replaces an unsafe client request id', async () => {
    const res = await request(makeApp()).get('/api/things/x').set('X-Request-Id', 'a b"c');
    expect(res.headers['x-request-id']).toMatch(/^[0-9a-f-]{36}$/);
  });

  it('accepts a well-formed client request id', async () => {
    const res = await request(makeApp()).get('/api/things/x').set('X-Request-Id', 'trace-abc_123');
    expect(res.headers['x-request-id']).toBe('trace-abc_123');
  });
});

describe('metricsGuard', () => {
  function run(req) {
    return new Promise((resolve) => {
      metricsGuard(req, {}, (err) => resolve(err));
    });
  }

  it('allows a loopback caller when no token is configured', async () => {
    const err = await run({ headers: {}, socket: { remoteAddress: '127.0.0.1' } });
    expect(err).toBeUndefined();
  });

  it('rejects a non-loopback caller when no token is configured', async () => {
    const err = await run({ headers: {}, socket: { remoteAddress: '203.0.113.10' } });
    expect(err.status).toBe(403);
    expect(err.code).toBe('metrics_forbidden');
  });

  it('requires and validates a bearer token when configured', async () => {
    const { createMetricsGuard } = require('../src/middleware/metricsGuard');
    const guard = createMetricsGuard({ token: 'secret-token' });
    const runGuard = (req) => new Promise((resolve) => guard(req, {}, (err) => resolve(err)));

    expect((await runGuard({ headers: {}, socket: { remoteAddress: '203.0.113.10' } })).status).toBe(401);
    const bad = await runGuard({
      headers: { authorization: 'Bearer wrong' },
      socket: { remoteAddress: '203.0.113.10' },
    });
    expect(bad.status).toBe(403);
    const ok = await runGuard({
      headers: { authorization: 'Bearer secret-token' },
      socket: { remoteAddress: '203.0.113.10' },
    });
    expect(ok).toBeUndefined();
  });
});
