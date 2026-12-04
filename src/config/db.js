'use strict';

const mongoose = require('mongoose');
const { config } = require('./index');
const logger = require('./logger');

let listenersBound = false;

function bindConnectionListeners(connection) {
  if (listenersBound) return;
  listenersBound = true;
  connection.on('error', (error) => logger.error('MongoDB connection error', { error: error.message }));
  connection.on('disconnected', () => logger.warn('MongoDB disconnected'));
}

async function connect(uri = config.mongoUri) {
  mongoose.set('strictQuery', true);
  await mongoose.connect(uri, { serverSelectionTimeoutMS: 10000, maxPoolSize: 20 });
  bindConnectionListeners(mongoose.connection);
  logger.info('MongoDB connected');
  return mongoose.connection;
}

async function disconnect() {
  await mongoose.connection.close();
}

module.exports = { connect, disconnect };
