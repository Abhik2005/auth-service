'use strict';

const { config } = require('../config');
const { AppError } = require('../utils/AppError');

function normalizeOrigin(origin) {
  return String(origin).trim().replace(/\/$/, '').toLowerCase();
}

/**
 * Builds the CORS origin validator. In non-production with no configured
 * allow-list, all origins are accepted so local front-ends work without extra
 * setup. Otherwise the origin must match the allow-list exactly (normalized for
 * case and a trailing slash) and same-origin/no-origin requests are allowed.
 * The literal `null` origin is always rejected because it is sent by sandboxed
 * frames and data: URLs and cannot be trusted.
 */
function buildOriginValidator(options = config) {
  const allowed = new Set((options.corsOrigins || []).map(normalizeOrigin));

  return function originValidator(origin, callback) {
    if (origin === 'null') {
      return callback(AppError.forbidden('Origin not allowed by CORS', 'cors_rejected'));
    }
    if (!origin) return callback(null, true);

    const allowAll = !options.isProduction && allowed.size === 0;
    if (allowAll || allowed.has(normalizeOrigin(origin))) return callback(null, true);

    return callback(AppError.forbidden('Origin not allowed by CORS', 'cors_rejected'));
  };
}

module.exports = { buildOriginValidator };
