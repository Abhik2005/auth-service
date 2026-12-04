'use strict';

const mongoose = require('mongoose');

const emailOutboxSchema = new mongoose.Schema(
  {
    kind: { type: String, default: 'general', index: true },
    encryptedPayload: { type: String, required: true },
    status: {
      type: String,
      enum: ['pending', 'processing', 'sent', 'dead'],
      default: 'pending',
      index: true,
    },
    attempts: { type: Number, default: 0 },
    maxAttempts: { type: Number, default: 5 },
    nextAttemptAt: { type: Date, default: () => new Date(), index: true },
    lockedAt: { type: Date, default: null },
    sentAt: { type: Date, default: null },
    lastError: { type: String, default: null },
    expiresAt: {
      type: Date,
      required: true,
      index: { expires: 0 },
    },
  },
  { timestamps: true },
);

emailOutboxSchema.index({ status: 1, nextAttemptAt: 1 });

module.exports = mongoose.model('EmailOutbox', emailOutboxSchema);
