'use strict';

const { config } = require('./config');
const logger = require('./config/logger');
const { connectRedis, closeRedis } = require('./config/redis');
const emailOutbox = require('./services/emailOutbox');

async function start() {
  const db = require('./config/db');
  await db.connect();

  // Connect Redis before the app is constructed. The rate-limit stores upload
  // their Lua scripts when they are created, and the client rejects commands
  // sent before it is ready, so building the app first left those stores
  // uninitialised and the login throttle on the in-memory fallback until a
  // reconnect. When Redis is configured but unreachable, refuse to start:
  // a replica that cannot share its lockout counters would silently grant the
  // full attempt budget on its own.
  const redis = await connectRedis();
  if (redis) logger.info('Redis ready for rate limiting and throttling');

  const { buildApp } = require('./app');
  const app = buildApp();
  emailOutbox.startWorker();
  const server = app.listen(config.port, () => {
    logger.info(`Auth service listening on port ${config.port}`, { env: config.env });
  });

  server.keepAliveTimeout = 65000;
  server.headersTimeout = 70000;

  let shuttingDown = false;
  const shutdown = async (signal, exitCode = 0) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info(`Received ${signal}, shutting down gracefully`);

    const forceTimer = setTimeout(() => {
      logger.error('Forced shutdown after timeout');
      process.exit(1);
    }, 10000);
    forceTimer.unref();

    server.close(async () => {
      try {
        emailOutbox.stopWorker();
        await db.disconnect();
        await closeRedis();
        logger.info('Shutdown complete');
        process.exit(exitCode);
      } catch (error) {
        logger.error('Error during shutdown', { error: error.message });
        process.exit(1);
      }
    });
  };

  ['SIGTERM', 'SIGINT'].forEach((signal) => process.on(signal, () => shutdown(signal, 0)));

  process.on('unhandledRejection', (reason) => {
    logger.error('Unhandled promise rejection', { error: reason?.message || String(reason) });
  });
  process.on('uncaughtException', (error) => {
    logger.error('Uncaught exception', { error: error.message, stack: error.stack });
    shutdown('uncaughtException', 1);
  });

  return server;
}

if (require.main === module) {
  start().catch((error) => {
    logger.error('Failed to start auth service', { error: error.message });
    process.exit(1);
  });
}

module.exports = { start };
