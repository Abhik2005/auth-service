'use strict';

const { MongoMemoryServer } = require('mongodb-memory-server');
const mongoose = require('mongoose');

let mongo;

async function startMongo() {
  if (mongoose.connection.readyState === 0) {
    mongo = mongo || (await MongoMemoryServer.create());
    await mongoose.connect(mongo.getUri('auth-service-test'));
  }
}

async function stopMongo() {
  await mongoose.disconnect();
  if (mongo) {
    await mongo.stop();
    mongo = null;
  }
}

async function clearDb() {
  const collections = await mongoose.connection.db.collections();
  await Promise.all(collections.map((collection) => collection.deleteMany({})));
}

module.exports = { startMongo, stopMongo, clearDb };
