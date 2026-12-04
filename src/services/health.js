'use strict';

function livenessPayload() {
  return { status: 'ok' };
}

function healthPayload({ mongoUp, uptimeSeconds, now = new Date() }) {
  return {
    status: mongoUp ? 'ok' : 'degraded',
    uptime: Math.round(uptimeSeconds),
    timestamp: now.toISOString(),
  };
}

function readinessPayload({ mongoUp, redisActive = false, redisReady = false }) {
  return {
    ready: Boolean(mongoUp && (!redisActive || redisReady)),
  };
}

module.exports = { healthPayload, readinessPayload, livenessPayload };
