'use strict';

const User = require('../models/User');
const { AppError } = require('../utils/AppError');
const { revokeAllForUser } = require('./sessionService');
const auditService = require('./auditService');

function escapeRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

async function listUsers({ page = 1, limit = 20, role, email } = {}) {
  const filter = {};
  if (role) filter.role = role;
  if (email) filter.email = { $regex: `^${escapeRegex(email)}`, $options: 'i' };

  const skip = (page - 1) * limit;
  const [users, total] = await Promise.all([
    User.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit),
    User.countDocuments(filter),
  ]);

  return {
    users: users.map((u) => u.toJSON()),
    pagination: {
      page,
      limit,
      total,
      totalPages: Math.max(1, Math.ceil(total / limit)),
    },
  };
}

async function updateUserRole(actorId, targetId, role, req = null) {
  if (String(actorId) === String(targetId)) {
    throw AppError.badRequest('Cannot change your own role', 'cannot_modify_self');
  }

  const user = await User.findById(targetId);
  if (!user) throw AppError.notFound('User not found', 'user_not_found');

  if (user.role !== role) {
    const previousRole = user.role;
    user.role = role;
    user.tokenVersion = (user.tokenVersion || 0) + 1;
    await user.save();
    await revokeAllForUser(user._id, 'role_change');
    await auditService.record({
      userId: user._id,
      actorId,
      event: 'admin_role_changed',
      req,
      metadata: { from: previousRole, to: role },
    });
  }

  return user.toJSON();
}

async function updateUserStatus(actorId, targetId, { disabled, reason = null }, req = null) {
  if (String(actorId) === String(targetId)) {
    throw AppError.badRequest('Cannot change your own account status', 'cannot_modify_self');
  }

  const user = await User.findById(targetId);
  if (!user) throw AppError.notFound('User not found', 'user_not_found');

  user.disabled = Boolean(disabled);
  user.disabledAt = disabled ? new Date() : null;
  user.disabledReason = disabled ? reason || null : null;
  if (disabled) {
    user.tokenVersion = (user.tokenVersion || 0) + 1;
  }
  await user.save();

  if (disabled) {
    await revokeAllForUser(user._id, 'account_disabled');
  }

  await auditService.record({
    userId: user._id,
    actorId,
    event: disabled ? 'admin_user_disabled' : 'admin_user_enabled',
    req,
    metadata: disabled && reason ? { reason } : {},
  });

  return user.toJSON();
}

async function revokeUserSessions(targetId, actorId = null, req = null) {
  const user = await User.findById(targetId);
  if (!user) throw AppError.notFound('User not found', 'user_not_found');

  user.tokenVersion = (user.tokenVersion || 0) + 1;
  await user.save();
  const revokedSessions = await revokeAllForUser(user._id, 'admin_revoked');
  await auditService.record({
    userId: user._id,
    actorId,
    event: 'admin_sessions_revoked',
    req,
    metadata: { revokedSessions },
  });
  return { revokedSessions };
}

module.exports = { listUsers, updateUserRole, updateUserStatus, revokeUserSessions };
