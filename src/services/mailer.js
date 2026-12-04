'use strict';

const nodemailer = require('nodemailer');
const { config } = require('../config');
const logger = require('../config/logger');
const emailOutbox = require('./emailOutbox');

let transporter = null;

function getTransport() {
  if (!config.mail.smtpUrl) return null;
  if (transporter) return transporter;
  transporter = nodemailer.createTransport(config.mail.smtpUrl, {
    connectionTimeout: 10000,
    greetingTimeout: 10000,
    socketTimeout: 15000,
  });
  return transporter;
}

async function deliverRaw({ to, subject, text, html }) {
  const transport = getTransport();
  if (!transport) return { skipped: true };
  try {
    return await transport.sendMail({ from: config.mail.from, to, subject, text, html });
  } catch (error) {
    logger.error('Email delivery failed', {
      subject,
      errorCode: error?.code,
      responseCode: error?.responseCode,
      error: String(error?.message || error).replace(/\S+@\S+/g, '[redacted-email]'),
    });
    throw error;
  }
}

async function send({ to, subject, text, html, kind = 'general' }) {
  const transport = getTransport();
  if (!transport) {
    logger.warn('SMTP not configured; skipping email delivery', { subject });
    return { skipped: true };
  }
  const job = await emailOutbox.enqueue({ to, subject, text, html, kind });
  try {
    const info = await deliverRaw({ to, subject, text, html });
    if (job) await emailOutbox.markSent(job._id);
    return info;
  } catch (error) {
    if (job) await emailOutbox.markFailed(job, error);
    throw error;
  }
}

function appLink(path, token) {
  const base = config.appUrl.replace(/\/$/, '');
  return `${base}${path}?token=${encodeURIComponent(token)}`;
}

/**
 * Verification is consumed by a POST endpoint, so the emailed link points at a
 * dedicated client route that can submit the token. Keeping the token in a
 * fragment-free query on a page (not an API call) avoids logging it server-side
 * on a naive GET.
 */
function sendVerificationEmail(to, token) {
  const link = appLink('/verify-email', token);
  return send({
    to,
    kind: 'verification',
    subject: 'Verify your email address',
    text: `Verify your email address by visiting: ${link}\n\nThis link expires in ${Math.round(
      config.security.emailVerificationTtlMs / 3600000,
    )} hours.`,
    html: `<p>Verify your email address by clicking the link below:</p><p><a href="${link}">Verify email</a></p>`,
  });
}

function sendPasswordResetEmail(to, token) {
  const link = appLink('/reset-password', token);
  return send({
    to,
    kind: 'password_reset',
    subject: 'Reset your password',
    text: `Reset your password by visiting: ${link}\n\nThis link expires in ${Math.round(
      config.security.passwordResetTtlMs / 60000,
    )} minutes. If you did not request this, ignore this email.`,
    html: `<p>Reset your password by clicking the link below:</p><p><a href="${link}">Reset password</a></p>`,
  });
}

function sendEmailChangeEmail(to, token) {
  const link = appLink('/confirm-email-change', token);
  return send({
    to,
    kind: 'email_change',
    subject: 'Confirm your new email address',
    text: `Confirm your new email address by visiting: ${link}\n\nThis link expires in ${Math.round(
      config.security.emailVerificationTtlMs / 3600000,
    )} hours.`,
    html: `<p>Confirm your new email address by clicking the link below:</p><p><a href="${link}">Confirm email change</a></p>`,
  });
}

module.exports = {
  send,
  deliverRaw,
  sendVerificationEmail,
  sendPasswordResetEmail,
  sendEmailChangeEmail,
};
