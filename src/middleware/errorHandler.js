'use strict';

const { AppError } = require('../utils/AppError');
const logger = require('../config/logger');
const metrics = require('../config/metrics');
const { config } = require('../config');

function notFound(req, _res, next) {
  next(AppError.notFound(`Route not found: ${req.method} ${req.route ? req.path : '/other'}`, 'not_found'));
}

function safeLogPath(req) {
  return req.route && typeof req.baseUrl === 'string' ? `${req.baseUrl}${req.route.path}` : '/other';
}

function errorHandler(err, req, res, next) {
  let status = err.status || err.statusCode || 500;
  let code = err.code || 'internal_error';
  let message = err.message || 'Internal server error';
  let details = err.details;

  if (err.name === 'ValidationError') {
    status = 400;
    code = 'validation_error';
    message = 'Validation failed';
    details = Object.values(err.errors || {}).map((e) => e.message);
  } else if (err.code === 11000 || err.code === 11001) {
    status = 409;
    code = 'conflict';
    message = 'Resource already exists';
  } else if (err.name === 'CastError') {
    status = 400;
    code = 'bad_request';
    message = 'Malformed identifier';
  } else if (err.type === 'entity.too.large') {
    status = 413;
    code = 'payload_too_large';
    message = 'Request body too large';
  } else if (err.type === 'entity.parse.failed') {
    status = 400;
    code = 'invalid_json';
    message = 'Request body is not valid JSON';
  }

  if (status >= 500 && err.expose !== true) {
    logger.error('Unhandled request error', {
      requestId: req.id,
      method: req.method,
      path: safeLogPath(req),
      error: err.message,
      stack: err.stack,
    });
    metrics.inc('http_errors_total', { code: 'internal' });
  } else if (status >= 400) {
    metrics.inc('http_errors_total', { code });
    if (status >= 500) {
      logger.warn('Request failed on a dependency', {
        requestId: req.id,
        method: req.method,
        path: safeLogPath(req),
        code,
      });
    }
  }

  if (res.headersSent) return next(err);

  const body = {
    error: {
      code,
      message: err.expose === true || status < 500 ? message : 'Internal server error',
      requestId: req.id,
    },
  };
  if (details) body.error.details = details;
  if (!config.isProduction && status >= 500) body.error.stack = err.stack;

  return res.status(status).json(body);
}

module.exports = { notFound, errorHandler };
