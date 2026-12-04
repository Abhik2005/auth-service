'use strict';

/**
 * Child process used by tests/loginThrottle.redis.test.js to prove the
 * distributed guarantee: several isolated processes, each with its own Redis
 * connection, race to reserve slots against the same key. Real distributed
 * lockout cannot be demonstrated inside one process.
 *
 * Usage (all values via argv so no env leakage):
 *   node redis-throttle-worker.js <url> <scope> <identifier> <startAtMs> <count>
 */

const Redis = require('ioredis');

const [, , url, scope, identifier, startAtRaw, countRaw] = process.argv;
const startAt = Number(startAtRaw);
const count = Number(countRaw);

const RESERVE_SCRIPT = `
local maxAttempts = tonumber(ARGV[1])
local lockMs = tonumber(ARGV[2])
if redis.call('EXISTS', KEYS[2]) == 1 then
  return 0
end
local attempts = redis.call('INCR', KEYS[1])
redis.call('PEXPIRE', KEYS[1], lockMs)
if attempts > maxAttempts then
  redis.call('DEL', KEYS[1])
  redis.call('SET', KEYS[2], '1', 'PX', lockMs)
  return 0
end
return 1
`;

const client = new Redis(url, { maxRetriesPerRequest: 2, enableOfflineQueue: false });

async function main() {
  // Shared barrier: every worker blocks until the same instant so the
  // reservations genuinely overlap instead of running in a staggered line.
  while (Date.now() < startAt) {
    await new Promise((resolve) => setTimeout(resolve, 2));
  }

  let allowed = 0;
  for (let i = 0; i < count; i += 1) {
    const result = await client.eval(
      RESERVE_SCRIPT,
      2,
      `${scope}:${identifier}:attempts`,
      `${scope}:${identifier}:lock`,
      '5',
      '60000',
    );
    if (Number(result) === 1) allowed += 1;
  }

  await client.quit();
  process.stdout.write(JSON.stringify({ allowed }));
}

main().catch((error) => {
  process.stderr.write(String(error && error.message));
  process.exit(1);
});
