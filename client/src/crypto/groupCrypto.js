/**
 * Group messaging cryptography using sender keys
 */

import { generateRandomBytes, encryptAESGCM, decryptAESGCM, hkdf } from './crypto';

class GroupSession {
  constructor(groupId) {
    this.groupId = groupId;
    this.groupMasterKey = null;
    this.senderKeys = new Map(); // userId -> sender key
    this.messageCounters = new Map(); // userId -> counter
  }

  // Initialize group with master key
  initialize(masterKey = null) {
    this.groupMasterKey = masterKey || generateRandomBytes(32);
    this.messageCounters = new Map();
  }

  // Add member with sender key
  addMember(userId, senderKey = null) {
    if (!senderKey) {
      senderKey = generateRandomBytes(32);
    }
    this.senderKeys.set(userId, senderKey);
    this.messageCounters.set(userId, 0);
  }

  // Remove member
  removeMember(userId) {
    this.senderKeys.delete(userId);
    this.messageCounters.delete(userId);
  }

  // Rotate group key (when member joins/leaves)
  rotateGroupKey() {
    this.groupMasterKey = generateRandomBytes(32);
    // All sender keys remain valid, but new messages use new master key
  }

  // Encrypt message for group
  async encryptMessage(senderId, plaintext) {
    const senderKey = this.senderKeys.get(senderId);
    if (!senderKey) {
      throw new Error('Sender not in group');
    }

    const counter = this.messageCounters.get(senderId) || 0;
    this.messageCounters.set(senderId, counter + 1);

    // Derive message key from sender key and counter
    const messageKeyMaterial = senderKey + counter.toString();
    const messageKey = await hkdf(messageKeyMaterial, this.groupMasterKey, 'message-key', 32);

    const { ciphertext, iv } = await encryptAESGCM(plaintext, messageKey);

    return {
      ciphertext,
      iv,
      senderId,
      counter,
      groupId: this.groupId
    };
  }

  // Decrypt message from group
  async decryptMessage(messagePacket) {
    const { ciphertext, iv, senderId, counter } = messagePacket;

    const senderKey = this.senderKeys.get(senderId);
    if (!senderKey) {
      throw new Error('Cannot decrypt: sender not in group');
    }

    // Derive message key
    const messageKeyMaterial = senderKey + counter.toString();
    const messageKey = await hkdf(messageKeyMaterial, this.groupMasterKey, 'message-key', 32);

    const plaintext = await decryptAESGCM(ciphertext, messageKey, iv);

    // Update counter (for replay protection)
    const currentCounter = this.messageCounters.get(senderId) || 0;
    if (counter >= currentCounter) {
      this.messageCounters.set(senderId, counter + 1);
    }

    return plaintext;
  }

  // Get state for persistence
  getState() {
    return {
      groupId: this.groupId,
      groupMasterKey: this.groupMasterKey,
      senderKeys: Object.fromEntries(this.senderKeys),
      messageCounters: Object.fromEntries(this.messageCounters)
    };
  }

  // Restore state
  restoreState(state) {
    this.groupId = state.groupId;
    this.groupMasterKey = state.groupMasterKey;
    this.senderKeys = new Map(Object.entries(state.senderKeys));
    this.messageCounters = new Map(Object.entries(state.messageCounters));
  }
}

export { GroupSession };
