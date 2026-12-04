'use strict';

const Joi = require('joi');

const email = Joi.string()
  .trim()
  .lowercase()
  .email({ tlds: { allow: false } })
  .max(254);
const password = Joi.string()
  .min(12)
  .max(128)
  .pattern(/[a-z]/, 'lowercase letter')
  .pattern(/[A-Z]/, 'uppercase letter')
  .pattern(/\d/, 'number')
  .pattern(/[^A-Za-z0-9]/, 'symbol')
  .messages({
    'string.min': 'Password must be at least 12 characters long',
    'string.max': 'Password must be at most 128 characters long',
    'string.pattern.name': 'Password must include at least one {#name}',
  });
const token = Joi.string().min(16).max(512);

const registerSchema = Joi.object({
  email: email.required().messages({
    'string.email': 'Please provide a valid email address',
    'any.required': 'Email is required',
  }),
  password: password.required().messages({ 'any.required': 'Password is required' }),
});

const loginSchema = Joi.object({
  email: email.required(),
  password: Joi.string().max(128).required(),
});

const mfaLoginSchema = Joi.object({
  mfaToken: Joi.string().max(2048).required(),
  code: Joi.string().max(32).required(),
});

const refreshSchema = Joi.object({
  refreshToken: Joi.string().max(512),
}).unknown(false);

const logoutSchema = Joi.object({
  refreshToken: Joi.string().max(512),
  allDevices: Joi.boolean().default(false),
}).unknown(false);

const verifyEmailSchema = Joi.object({
  token: token.required(),
});

const resendVerificationSchema = Joi.object({
  email: email.required(),
});

const forgotPasswordSchema = Joi.object({
  email: email.required(),
});

const resetPasswordSchema = Joi.object({
  token: token.required(),
  password: password.required(),
});

const changePasswordSchema = Joi.object({
  currentPassword: Joi.string().max(128).required(),
  newPassword: password.required().disallow(Joi.ref('currentPassword')).messages({
    'any.invalid': 'New password must differ from the current password',
  }),
});

const mfaSetupSchema = Joi.object({
  password: Joi.string().max(128).required(),
});

const mfaConfirmSchema = Joi.object({
  code: Joi.string().max(32).required(),
});

const mfaDisableSchema = Joi.object({
  password: Joi.string().max(128).required(),
  code: Joi.string().max(32).required(),
});

const deleteAccountSchema = Joi.object({
  password: Joi.string().max(128).required(),
});

const objectIdParamSchema = Joi.object({
  id: Joi.string()
    .hex()
    .length(24)
    .required()
    .messages({ 'string.hex': 'Malformed identifier', 'string.length': 'Malformed identifier' }),
});

const adminListUsersSchema = Joi.object({
  page: Joi.number().integer().min(1).default(1),
  limit: Joi.number().integer().min(1).max(100).default(20),
  role: Joi.string().valid('user', 'admin'),
  email: Joi.string().trim().lowercase().max(254),
});

const adminUpdateRoleSchema = Joi.object({
  role: Joi.string().valid('user', 'admin').required(),
});

const adminUpdateStatusSchema = Joi.object({
  disabled: Joi.boolean().required(),
  reason: Joi.string().trim().max(200).allow('', null),
});

const changeEmailSchema = Joi.object({
  password: Joi.string().max(128).required(),
  newEmail: email.required(),
});

const confirmEmailChangeSchema = Joi.object({
  token: token.required(),
});

const auditLogQuerySchema = Joi.object({
  page: Joi.number().integer().min(1).default(1),
  limit: Joi.number().integer().min(1).max(100).default(20),
  event: Joi.string().trim().max(64),
});

const adminAuditLogQuerySchema = auditLogQuerySchema.keys({
  userId: Joi.string().hex().length(24),
});

const oauthProviderParamSchema = Joi.object({
  provider: Joi.string()
    .pattern(/^[a-z0-9_-]{1,32}$/i)
    .required(),
});

const oauthStartQuerySchema = Joi.object({
  redirectUri: Joi.string().uri().max(512),
  redirect: Joi.boolean().default(false),
});

const oauthCallbackSchema = Joi.object({
  code: Joi.string().max(4096).required(),
  state: Joi.string().max(4096).required(),
});

const webauthnRegisterVerifySchema = Joi.object({
  id: Joi.string().max(512),
  rawId: Joi.string().max(512),
  name: Joi.string().trim().max(64).default('Passkey'),
  transports: Joi.array().items(Joi.string().max(32)).max(8),
  response: Joi.object({
    clientDataJSON: Joi.string().max(4096).required(),
    attestationObject: Joi.string().max(16384).required(),
  }).required(),
});

const webauthnLoginOptionsSchema = Joi.object({
  email: email.optional(),
});

const webauthnLoginVerifySchema = Joi.object({
  challengeToken: Joi.string().max(2048).required(),
  id: Joi.string().max(512).required(),
  rawId: Joi.string().max(512),
  response: Joi.object({
    clientDataJSON: Joi.string().max(4096).required(),
    authenticatorData: Joi.string().max(4096).required(),
    signature: Joi.string().max(2048).required(),
    userHandle: Joi.string().allow('', null).max(512),
  }).required(),
});

const credentialIdParamSchema = Joi.object({
  id: Joi.string().min(8).max(512).required(),
});

module.exports = {
  registerSchema,
  loginSchema,
  mfaLoginSchema,
  refreshSchema,
  logoutSchema,
  verifyEmailSchema,
  resendVerificationSchema,
  forgotPasswordSchema,
  resetPasswordSchema,
  changePasswordSchema,
  mfaSetupSchema,
  mfaConfirmSchema,
  mfaDisableSchema,
  deleteAccountSchema,
  objectIdParamSchema,
  adminListUsersSchema,
  adminUpdateRoleSchema,
  adminUpdateStatusSchema,
  changeEmailSchema,
  confirmEmailChangeSchema,
  auditLogQuerySchema,
  adminAuditLogQuerySchema,
  oauthProviderParamSchema,
  oauthStartQuerySchema,
  oauthCallbackSchema,
  webauthnRegisterVerifySchema,
  webauthnLoginOptionsSchema,
  webauthnLoginVerifySchema,
  credentialIdParamSchema,
};
