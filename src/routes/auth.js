'use strict';

const express = require('express');

const authController = require('../controllers/authController');
const { authenticate, requireRole } = require('../middleware/auth');
const { validate } = require('../middleware/validate');
const { authLimiter, loginLimiter, passwordResetLimiter } = require('../middleware/rateLimiters');
const {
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
} = require('../utils/validation');

const router = express.Router();

router.post('/register', authLimiter, validate(registerSchema), authController.register);
router.post('/login', loginLimiter, validate(loginSchema), authController.login);
router.post('/login/mfa', loginLimiter, validate(mfaLoginSchema), authController.mfaLogin);
router.post('/refresh', authLimiter, validate(refreshSchema), authController.refresh);
router.post('/logout', validate(logoutSchema), authController.logout);

router.post('/verify-email', authLimiter, validate(verifyEmailSchema), authController.verifyEmail);
router.post(
  '/resend-verification',
  passwordResetLimiter,
  validate(resendVerificationSchema),
  authController.resendVerification,
);

router.post(
  '/forgot-password',
  passwordResetLimiter,
  validate(forgotPasswordSchema),
  authController.forgotPassword,
);
router.post(
  '/reset-password',
  passwordResetLimiter,
  validate(resetPasswordSchema),
  authController.resetPassword,
);

router.get('/me', authenticate, authController.me);
router.delete('/me', authenticate, authLimiter, validate(deleteAccountSchema), authController.deleteMe);
router.post(
  '/change-password',
  authenticate,
  authLimiter,
  validate(changePasswordSchema),
  authController.changePassword,
);
router.post(
  '/change-email',
  authenticate,
  authLimiter,
  validate(changeEmailSchema),
  authController.changeEmail,
);
router.post(
  '/confirm-email-change',
  authLimiter,
  validate(confirmEmailChangeSchema),
  authController.confirmEmailChange,
);
router.get('/audit-logs', authenticate, validate(auditLogQuerySchema, 'query'), authController.auditLogs);
router.get('/sessions', authenticate, authController.sessions);
router.delete(
  '/sessions/:id',
  authenticate,
  validate(objectIdParamSchema, 'params'),
  authController.revokeSession,
);

router.post('/mfa/setup', authenticate, authLimiter, validate(mfaSetupSchema), authController.startMfa);
router.post('/mfa/confirm', authenticate, authLimiter, validate(mfaConfirmSchema), authController.confirmMfa);
router.post('/mfa/disable', authenticate, authLimiter, validate(mfaDisableSchema), authController.disableMfa);

router.get(
  '/admin/users',
  authenticate,
  requireRole('admin'),
  validate(adminListUsersSchema, 'query'),
  authController.adminListUsers,
);
router.patch(
  '/admin/users/:id/role',
  authenticate,
  requireRole('admin'),
  authLimiter,
  validate(objectIdParamSchema, 'params'),
  validate(adminUpdateRoleSchema),
  authController.adminUpdateRole,
);
router.patch(
  '/admin/users/:id/status',
  authenticate,
  requireRole('admin'),
  authLimiter,
  validate(objectIdParamSchema, 'params'),
  validate(adminUpdateStatusSchema),
  authController.adminUpdateStatus,
);
router.post(
  '/admin/users/:id/revoke-sessions',
  authenticate,
  requireRole('admin'),
  authLimiter,
  validate(objectIdParamSchema, 'params'),
  authController.adminRevokeSessions,
);
router.get(
  '/admin/audit-logs',
  authenticate,
  requireRole('admin'),
  validate(adminAuditLogQuerySchema, 'query'),
  authController.adminAuditLogs,
);

router.get('/oauth/providers', authController.oauthProviders);
router.get(
  '/oauth/:provider/start',
  authLimiter,
  validate(oauthProviderParamSchema, 'params'),
  validate(oauthStartQuerySchema, 'query'),
  authController.oauthStart,
);
router.post(
  '/oauth/:provider/callback',
  loginLimiter,
  validate(oauthProviderParamSchema, 'params'),
  validate(oauthCallbackSchema),
  authController.oauthCallback,
);

router.post('/webauthn/register/options', authenticate, authLimiter, authController.webauthnRegisterOptions);
router.post(
  '/webauthn/register/verify',
  authenticate,
  authLimiter,
  validate(webauthnRegisterVerifySchema),
  authController.webauthnRegisterVerify,
);
router.post(
  '/webauthn/login/options',
  loginLimiter,
  validate(webauthnLoginOptionsSchema),
  authController.webauthnLoginOptions,
);
router.post(
  '/webauthn/login/verify',
  loginLimiter,
  validate(webauthnLoginVerifySchema),
  authController.webauthnLoginVerify,
);
router.get('/webauthn/credentials', authenticate, authController.webauthnCredentials);
router.delete(
  '/webauthn/credentials/:id',
  authenticate,
  authLimiter,
  validate(credentialIdParamSchema, 'params'),
  authController.webauthnRemoveCredential,
);

module.exports = router;
