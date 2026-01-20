// In-memory database for demonstration
// In production, use a proper database like PostgreSQL or MongoDB

const users = new Map(); // userId -> user data
const identityKeys = new Map(); // userId -> identity public key
const signedPreKeys = new Map(); // userId -> signed pre key
const oneTimePreKeys = new Map(); // userId -> array of one-time pre keys
const offlineMessages = new Map(); // userId -> array of encrypted messages
const groups = new Map(); // groupId -> group data

function initializeDatabase() {
  console.log('Database initialized (in-memory)');
}

function createUser(userId, username) {
  users.set(userId, {
    userId,
    username,
    createdAt: Date.now()
  });
  return users.get(userId);
}

function getUser(userId) {
  return users.get(userId);
}

function storeIdentityKey(userId, publicKey) {
  identityKeys.set(userId, publicKey);
}

function getIdentityKey(userId) {
  return identityKeys.get(userId);
}

function storeSignedPreKey(userId, preKey) {
  signedPreKeys.set(userId, preKey);
}

function getSignedPreKey(userId) {
  return signedPreKeys.get(userId);
}

function addOneTimePreKey(userId, preKey) {
  if (!oneTimePreKeys.has(userId)) {
    oneTimePreKeys.set(userId, []);
  }
  oneTimePreKeys.get(userId).push(preKey);
}

function getOneTimePreKey(userId) {
  const keys = oneTimePreKeys.get(userId);
  if (!keys || keys.length === 0) {
    return null;
  }
  return keys.shift(); // Remove and return first key
}

function storeOfflineMessage(userId, messagePacket, senderId = null) {
  if (!offlineMessages.has(userId)) {
    offlineMessages.set(userId, []);
  }
  // Store with senderId if provided
  offlineMessages.get(userId).push({
    senderId: senderId,
    messagePacket: messagePacket,
    timestamp: Date.now()
  });
}

function getOfflineMessages(userId) {
  const messages = offlineMessages.get(userId) || [];
  offlineMessages.set(userId, []); // Clear after retrieval
  return messages;
}

function createGroup(groupId, creatorId, members) {
  groups.set(groupId, {
    groupId,
    creatorId,
    members: new Set(members),
    createdAt: Date.now()
  });
  return groups.get(groupId);
}

function getGroup(groupId) {
  return groups.get(groupId);
}

function addGroupMember(groupId, userId) {
  const group = groups.get(groupId);
  if (group) {
    group.members.add(userId);
  }
}

function removeGroupMember(groupId, userId) {
  const group = groups.get(groupId);
  if (group) {
    group.members.delete(userId);
  }
}

module.exports = {
  initializeDatabase,
  createUser,
  getUser,
  storeIdentityKey,
  getIdentityKey,
  storeSignedPreKey,
  getSignedPreKey,
  addOneTimePreKey,
  getOneTimePreKey,
  storeOfflineMessage,
  getOfflineMessages,
  createGroup,
  getGroup,
  addGroupMember,
  removeGroupMember
};
