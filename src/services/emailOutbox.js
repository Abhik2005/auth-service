'use strict';

const mongoose = require('mongoose');
const EmailOutbox = require('../models/EmailOutbox');
const { config } = require('../config');
const { encryptSecret, decryptSecret } = require('../utils/crypto');
const logger = require('../config/logger');
const metrics = require('../config/metrics');

const STALE_LOCK_MS = 2 * 60 * 1000;
let workerTimer = null;
let workerRunning = false;

function sanitizeError(err) {
  return String(err?.message || err || 'unknown error')
    .replace(/\S+@\S+/g, '[redacted-email]')
    .slice(0, 500);
}

function backoffMs(attempts) {
  return Math.min(60 * 60 * 1000, 15000 * 2 ** Math.max(0, attempts - 1));
}

function isDbReady() {
  return mongoose.connection.readyState === 1;
}

async function enqueue({ to, subject, text, html, kind = 'general' }) {
  if (!isDbReady()) return null;
  const encryptedPayload = encryptSecret(JSON.stringify({ to, subject, text, html }));
  const expiresAt = new Date(Date.now() + config.mail.outboxTtlDays * 24 * 60 * 60 * 1000);
  return EmailOutbox.create({
    kind,
    encryptedPayload,
    status: 'processing',
    attempts: 0,
    maxAttempts: config.mail.outboxMaxAttempts,
    lockedAt: new Date(),
    expiresAt,
  });
}

async function markSent(jobId) {
  if (!jobId || !isDbReady()) return;
  metrics.inc('email_outbox_sent_total');
  await EmailOutbox.updateOne(
    { _id: jobId },
    { $set: { status: 'sent', sentAt: new Date(), lockedAt: null, lastError: null } },
  );
}

async function markFailed(job, error) {
  if (!job?._id || !isDbReady()) return;
  const nextAttempts = (job.attempts || 0) + 1;
  const maxAttempts = job.maxAttempts || config.mail.outboxMaxAttempts;
  const dead = nextAttempts >= maxAttempts;
  const lastError = sanitizeError(error);

  if (dead) {
    metrics.inc('email_outbox_dead_total');
    logger.error('Email outbox job exhausted retries', { jobId: String(job._id), kind: job.kind, lastError });
  } else {
    metrics.inc('email_outbox_retry_total');
  }

  await EmailOutbox.updateOne(
    { _id: job._id },
    {
      $set: {
        status: dead ? 'dead' : 'pending',
        attempts: nextAttempts,
        lockedAt: null,
        lastError,
        ...(dead ? {} : { nextAttemptAt: new Date(Date.now() + backoffMs(nextAttempts)) }),
      },
    },
  );
}

async function processDue({ deliverFn, limit = 20 } = {}) {
  if (!isDbReady() || !config.mail.smtpUrl) {
    return { processed: 0, sent: 0, failed: 0 };
  }

  const deliver = deliverFn || require('./mailer').deliverRaw;
  const now = new Date();
  const staleCutoff = new Date(now.getTime() - STALE_LOCK_MS);

  await EmailOutbox.updateMany(
    { status: 'processing', lockedAt: { $lte: staleCutoff } },
    { $set: { status: 'pending', lockedAt: null } },
  );

  let processed = 0;
  let sent = 0;
  let failed = 0;

  for (let i = 0; i < limit; i += 1) {
    const job = await EmailOutbox.findOneAndUpdate(
      { status: 'pending', nextAttemptAt: { $lte: new Date() } },
      { $set: { status: 'processing', lockedAt: new Date() } },
      { sort: { nextAttemptAt: 1 }, new: true },
    );
    if (!job) break;

    processed += 1;
    try {
      const payload = JSON.parse(decryptSecret(job.encryptedPayload));
      await deliver(payload);
      await markSent(job._id);
      sent += 1;
    } catch (error) {
      await markFailed(job, error);
      failed += 1;
    }
  }

  return { processed, sent, failed };
}

function startWorker() {
  if (workerTimer || !config.mail.smtpUrl) return;
  workerTimer = setInterval(async () => {
    if (workerRunning) return;
    workerRunning = true;
    try {
      await processDue();
    } catch (error) {
      logger.warn('Email outbox worker cycle failed', { error: error?.message });
    } finally {
      workerRunning = false;
    }
  }, config.mail.outboxPollMs);
  workerTimer.unref?.();
}

function stopWorker() {
  if (!workerTimer) return;
  clearInterval(workerTimer);
  workerTimer = null;
}

module.exports = {
  enqueue,
  markSent,
  markFailed,
  processDue,
  startWorker,
  stopWorker,
  backoffMs,
};
