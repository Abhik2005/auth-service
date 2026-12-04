'use strict';

const path = require('path');
const express = require('express');
const mongoose = require('mongoose');

const { config } = require('./config');
const metrics = require('./config/metrics');
const { getRedis } = require('./config/redis');
const authRoutes = require('./routes/auth');
const { apiLimiter } = require('./middleware/rateLimiters');
const { buildOriginValidator } = require('./middleware/cors');
const { requestContext } = require('./middleware/requestContext');
const { csrfProtection } = require('./middleware/csrf');
const { metricsGuard } = require('./middleware/metricsGuard');
const { notFound, errorHandler } = require('./middleware/errorHandler');
const { healthPayload, readinessPayload, livenessPayload } = require('./services/health');
const { getJwks } = require('./utils/token');

const cors = require('cors');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');

const PUBLIC_DIR = path.resolve(__dirname, '../public');
const serveStaticUi = express.static(PUBLIC_DIR, { maxAge: '1h', index: 'index.html' });

function uiMiddleware(req, res, next) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return next();
  if (req.path !== '/' && !req.path.startsWith('/assets/')) return next();
  return uiCsp(req, res, (err) => {
    if (err) return next(err);
    return serveStaticUi(req, res, next);
  });
}

const uiCsp = helmet.contentSecurityPolicy({
  useDefaults: true,
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'"],
    styleSrc: ["'self'"],
    fontSrc: ["'self'"],
    imgSrc: ["'self'", 'data:'],
    connectSrc: ["'self'"],
    objectSrc: ["'none'"],
    baseUri: ["'none'"],
    frameAncestors: ["'none'"],
  },
});

function buildApp({
  enableMetrics = config.observability.metrics,
  trustProxy = config.trustProxy,
  mongoUp = () => mongoose.connection.readyState === 1,
  redisState = () => {
    const redis = getRedis();
    return { active: Boolean(redis), ready: Boolean(redis && redis.status === 'ready') };
  },
} = {}) {
  const app = express();

  app.disable('x-powered-by');
  if (trustProxy) app.set('trust proxy', trustProxy === true ? 1 : trustProxy);

  app.use(requestContext);
  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: true,
        directives: {
          defaultSrc: ["'none'"],
          frameAncestors: ["'none'"],
        },
      },
      crossOriginResourcePolicy: { policy: 'same-site' },
    }),
  );
  app.use(
    cors({
      origin: buildOriginValidator(),
      credentials: true,
      maxAge: 600,
      allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token', 'X-Request-Id'],
      exposedHeaders: ['X-Request-Id'],
    }),
  );
  app.use(express.json({ limit: config.bodyLimit }));
  app.use(express.urlencoded({ extended: false, limit: config.bodyLimit }));
  app.use(cookieParser());
  app.use('/api', apiLimiter);
  app.use('/api/auth', csrfProtection);
  app.get('/api/health/live', (_req, res) => res.status(200).json(livenessPayload()));

  app.get('/api/health', (_req, res) => {
    const { active: redisActive, ready: redisReady } = redisState();
    const payload = healthPayload({
      mongoUp: mongoUp(),
      redisActive,
      redisReady,
      uptimeSeconds: process.uptime(),
    });
    return res.status(payload.status === 'ok' ? 200 : 503).json(payload);
  });

  app.get('/api/health/ready', (_req, res) => {
    const { active: redisActive, ready: redisReady } = redisState();
    const payload = readinessPayload({ mongoUp: mongoUp(), redisActive, redisReady });
    return res.status(payload.ready ? 200 : 503).json({ ready: payload.ready });
  });

  if (enableMetrics) {
    app.get('/metrics', apiLimiter, metricsGuard, (_req, res) => {
      metrics.setGauge('process_uptime_seconds', {}, Math.round(process.uptime()));
      metrics.setGauge('mongo_connection_up', {}, mongoUp() ? 1 : 0);
      res.type('text/plain; version=0.0.4').send(metrics.render());
    });
  }

  app.get('/.well-known/jwks.json', (_req, res) => {
    res.set('Cache-Control', 'public, max-age=300');
    return res.status(200).json(getJwks());
  });

  app.use(uiMiddleware);

  app.use('/api/auth', authRoutes);
  app.use(notFound);
  app.use(errorHandler);

  return app;
}

const app = buildApp();

module.exports = app;
module.exports.buildApp = buildApp;
