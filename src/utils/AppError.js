'use strict';

class AppError extends Error {
  constructor(message, { status = 500, code = 'internal_error', details, expose } = {}) {
    super(message);
    this.name = 'AppError';
    this.status = status;
    this.code = code;
    this.details = details;
    this.expose = expose === undefined ? status < 500 : Boolean(expose);
    Error.captureStackTrace?.(this, AppError);
  }

  static badRequest(message = 'Bad request', code = 'bad_request', details) {
    return new AppError(message, { status: 400, code, details });
  }

  static unauthorized(message = 'Unauthorized', code = 'unauthorized') {
    return new AppError(message, { status: 401, code });
  }

  static forbidden(message = 'Forbidden', code = 'forbidden') {
    return new AppError(message, { status: 403, code });
  }

  static notFound(message = 'Not found', code = 'not_found') {
    return new AppError(message, { status: 404, code });
  }

  static conflict(message = 'Conflict', code = 'conflict') {
    return new AppError(message, { status: 409, code });
  }

  static tooMany(message = 'Too many requests', code = 'too_many_requests') {
    return new AppError(message, { status: 429, code });
  }

  static serviceUnavailable(message = 'Service temporarily unavailable', code = 'service_unavailable') {
    return new AppError(message, { status: 503, code, expose: true });
  }
}

module.exports = { AppError };
