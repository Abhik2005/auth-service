'use strict';

function cookies(res) {
  return res.headers['set-cookie'] || [];
}

function cookieValue(res, name) {
  const entry = cookies(res).find((c) => c.startsWith(`${name}=`));
  if (!entry) return null;
  return entry.split(';')[0].slice(name.length + 1);
}

function refreshToken(res) {
  return cookieValue(res, 'refresh_token');
}

function csrfToken(res) {
  return cookieValue(res, 'csrf_token');
}

function cookieHeader(res) {
  return cookies(res)
    .map((c) => c.split(';')[0])
    .join('; ');
}

async function refresh(agent, res, body = {}) {
  return agent
    .post('/api/auth/refresh')
    .set('Cookie', cookieHeader(res))
    .set('X-CSRF-Token', csrfToken(res))
    .send(body);
}

module.exports = { cookies, cookieValue, refreshToken, csrfToken, cookieHeader, refresh };
