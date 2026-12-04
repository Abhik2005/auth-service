'use strict';

const mongoose = require('mongoose');
const { config } = require('../config');

const sessionSchema = new mongoose.Schema(
  {
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
      index: true,
    },
    refreshTokenHash: {
      type: String,
      required: true,
      unique: true,
    },
    family: {
      type: String,
      required: true,
      index: true,
    },
    userAgent: { type: String, default: '' },
    ip: { type: String, default: '' },
    revokedAt: { type: Date, default: null },
    revokedReason: { type: String, default: null },
    rotatedAt: { type: Date, default: null },
    replacedBy: { type: String, default: null },
    graceReplayUsedAt: { type: Date, default: null },
    tokenVersion: { type: Number, default: 0 },
    absoluteExpiresAt: {
      type: Date,
      required: true,
      index: true,
    },
    expiresAt: {
      type: Date,
      required: true,
      index: { expires: 0 },
    },
  },
  { timestamps: true },
);

sessionSchema.index({ user: 1, revokedAt: 1 });
sessionSchema.index({ user: 1, createdAt: -1 });

sessionSchema.methods.isWithinGrace = function isWithinGrace() {
  if (!this.rotatedAt) return false;
  return Date.now() - this.rotatedAt.getTime() <= config.security.refreshGraceMs;
};

module.exports = mongoose.model('Session', sessionSchema);
module.exports.refreshTtlMs = config.jwt.refreshTtlMs;
