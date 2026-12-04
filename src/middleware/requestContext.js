'use strict';

const crypto = require('crypto');
const { config } = require('../config');
const logger = require('../config/logger');
const metrics = require('../config/metrics');

const SAFE_PATH = /^\/api\/([a-z0-9][a-z0-9/_:.-]*)/i;
const SAFE_REQUEST_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const MAX_PATH_SEGMENTS = 4;

function routeLabel(req) {
  if (!req.route) return '/other';
  const base = `${req.baseUrl || ''}${req.route.path}`;
  const match = SAFE_PATH.exec(base);
  if (!match) return '/other';

  const segments = match[1]
    .split('/')
    .filter(Boolean)
    .map((segment) => (/^[0-9a-f]{24}$/i.test(segment) ? ':id' : segment.slice(0, 40)))
    .slice(0, MAX_PATH_SEGMENTS);

  return `/api/${segments.join('/')}`;
}

function requestContext(req, res, next) {
  const incoming = req.get('x-request-id');
  req.id = incoming && SAFE_REQUEST_ID.test(incoming) ? incoming : crypto.randomUUID();
  res.set('x-request-id', req.id);

  const started = process.hrtime.bigint();

  res.on('finish', () => {
    const durationMs = Number(process.hrtime.bigint() - started) / 1e6;
    const labels = {
      method: req.method,
      route: routeLabel(req),
      status: res.statusCode,
    };

    metrics.inc('http_requests_total', labels);
    metrics.observe('http_request_duration_seconds', labels, durationMs / 1000);

    if (!config.observability.logRequests) return;
    if (req.originalUrl === '/api/health' || req.originalUrl === '/api/health/ready') return;

    const level = res.statusCode >= 500 ? 'error' : res.statusCode >= 400 ? 'warn' : 'info';
    logger[level]('http_request', {
      requestId: req.id,
      method: req.method,
      path: req.route ? req.originalUrl.split('?')[0] : '/other',
      status: res.statusCode,
      durationMs: Math.round(durationMs * 100) / 100,
      ip: req.ip,
    });
  });

  next();
}

module.exports = { requestContext, routeLabel };
