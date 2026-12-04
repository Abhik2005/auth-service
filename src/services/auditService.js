'use strict';

const AuditLog = require('../models/AuditLog');
const { config } = require('../config');
const logger = require('../config/logger');
const metrics = require('../config/metrics');

function requestMeta(req) {
  if (!req) return { ip: '', userAgent: '' };
  return {
    ip: String(req.ip || '').slice(0, 64),
    userAgent: String(req.get?.('user-agent') || '').slice(0, 300),
  };
}

async function record({ userId = null, actorId = null, event, req = null, metadata = {} }) {
  metrics.inc('security_events_total', { event });
  try {
    const expiresAt = new Date(Date.now() + config.observability.auditLogTtlDays * 24 * 60 * 60 * 1000);
    await AuditLog.create({
      user: userId || null,
      actor: actorId || userId || null,
      event,
      ...requestMeta(req),
      metadata,
      expiresAt,
    });
  } catch (error) {
    metrics.inc('audit_log_errors_total', { event });
    logger.warn('Failed to persist security audit event', { event, error: error?.message });
  }
}

async function listLogs({ page = 1, limit = 20, userId, event } = {}) {
  const filter = {};
  if (userId) filter.user = userId;
  if (event) filter.event = event;

  const skip = (page - 1) * limit;
  const [logs, total] = await Promise.all([
    AuditLog.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit),
    AuditLog.countDocuments(filter),
  ]);

  return {
    logs: logs.map((l) => l.toJSON()),
    pagination: {
      page,
      limit,
      total,
      totalPages: Math.max(1, Math.ceil(total / limit)),
    },
  };
}

module.exports = { record, listLogs };
