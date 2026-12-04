'use strict';

const mongoose = require('mongoose');

const userSchema = new mongoose.Schema(
  {
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
      index: true,
    },
    passwordHash: {
      type: String,
      required: false,
      default: null,
      select: false,
    },
    role: {
      type: String,
      enum: ['user', 'admin'],
      default: 'user',
    },
    emailVerified: {
      type: Boolean,
      default: false,
    },
    disabled: {
      type: Boolean,
      default: false,
    },
    disabledAt: { type: Date, default: null },
    disabledReason: { type: String, default: null },
    pendingEmail: { type: String, lowercase: true, trim: true, select: false },
    pendingEmailTokenHash: { type: String, select: false },
    pendingEmailExpiresAt: { type: Date, select: false },
    emailVerificationTokenHash: { type: String, select: false },
    emailVerificationExpiresAt: { type: Date, select: false },
    passwordResetTokenHash: { type: String, select: false },
    passwordResetExpiresAt: { type: Date, select: false },
    passwordChangedAt: { type: Date, default: null },
    lastLoginAt: { type: Date, default: null },
    mfa: {
      enabled: { type: Boolean, default: false },
      secret: { type: String, select: false },
      pendingSecret: { type: String, select: false },
      backupCodeHashes: { type: [String], select: false, default: [] },
      enrolledAt: { type: Date, default: null },
    },
    mfaChallengeHash: { type: String, select: false },
    mfaChallengeExpiresAt: { type: Date, select: false },
    mfaLastUsedStep: { type: Number, default: null, select: false },
    oauthAccounts: {
      type: [
        {
          _id: false,
          provider: { type: String, required: true },
          providerId: { type: String, required: true },
          linkedAt: { type: Date, default: Date.now },
        },
      ],
      default: [],
    },
    webauthnCredentials: {
      type: [
        {
          _id: false,
          credentialId: { type: String, required: true },
          publicKeyJwk: { type: mongoose.Schema.Types.Mixed, required: true },
          alg: { type: Number, required: true },
          counter: { type: Number, default: 0 },
          transports: { type: [String], default: [] },
          name: { type: String, default: 'Passkey' },
          createdAt: { type: Date, default: Date.now },
          lastUsedAt: { type: Date, default: null },
        },
      ],
      default: [],
    },
    webauthnChallengeHash: { type: String, select: false },
    webauthnChallengeExpiresAt: { type: Date, select: false },
    tokenVersion: { type: Number, default: 0 },
  },
  {
    timestamps: true,
    toJSON: {
      transform(_doc, ret) {
        ret.id = ret._id;
        delete ret._id;
        delete ret.__v;
        delete ret.passwordHash;
        delete ret.pendingEmail;
        delete ret.pendingEmailTokenHash;
        delete ret.pendingEmailExpiresAt;
        delete ret.emailVerificationTokenHash;
        delete ret.emailVerificationExpiresAt;
        delete ret.passwordResetTokenHash;
        delete ret.passwordResetExpiresAt;
        delete ret.mfaChallengeHash;
        delete ret.mfaChallengeExpiresAt;
        delete ret.mfaLastUsedStep;
        delete ret.webauthnChallengeHash;
        delete ret.webauthnChallengeExpiresAt;
        if (Array.isArray(ret.webauthnCredentials)) {
          ret.webauthnCredentials = ret.webauthnCredentials.map((c) => ({
            id: c.credentialId,
            name: c.name,
            createdAt: c.createdAt,
            lastUsedAt: c.lastUsedAt || null,
          }));
        }
        if (ret.mfa) {
          ret.mfa = { enabled: Boolean(ret.mfa.enabled), enrolledAt: ret.mfa.enrolledAt || null };
        }
        return ret;
      },
    },
  },
);

userSchema.index({ emailVerificationTokenHash: 1 });
userSchema.index({ passwordResetTokenHash: 1 });
userSchema.index({ pendingEmailTokenHash: 1 });
userSchema.index({ 'oauthAccounts.provider': 1, 'oauthAccounts.providerId': 1 });
userSchema.index({ 'webauthnCredentials.credentialId': 1 });

module.exports = mongoose.model('User', userSchema);
