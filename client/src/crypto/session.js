/**
 * Session management and Double Ratchet implementation
 */

import {
  deriveSharedSecret,
  hkdf,
  generateRandomBytes,
  encryptAESGCM,
  decryptAESGCM,
  signData,
  verifySignature,
  base64ToArrayBuffer,
  arrayBufferToBase64
} from './crypto';

class DoubleRatchetSession {
  constructor(ourIdentityPrivateKey, theirIdentityPublicKey) {
    this.ourIdentityPrivateKey = ourIdentityPrivateKey;
    this.theirIdentityPublicKey = theirIdentityPublicKey;
    
    // Root key for deriving chain keys
    this.rootKey = null;
    
    // Sending chain (for messages we send)
    this.sendingChainKey = null;
    this.sendingMessageNumber = 0;
    
    // Receiving chain (for messages we receive)
    this.receivingChainKey = null;
    this.receivingMessageNumber = 0;
    
    // Previous chain keys (for out-of-order messages)
    this.previousChainKeys = new Map();
    
    // DH ratchet key pair
    this.ourDHKeyPair = null;
    this.theirDHPublicKey = null;
    
    // Store the one-time pre-key public key used (for first message)
    // This helps the receiver identify which key was consumed
    this.usedOneTimePreKeyPublicKey = null;
    
    // Session state
    this.isInitialized = false;
  }

  // Initialize session from pre-key bundle
  async initializeSession(ourIdentityPrivateKey, ourSignedPreKeyPrivateKey, 
                          theirIdentityPublicKey, theirSignedPreKeyPublicKey, 
                          theirOneTimePreKeyPublicKey = null,
                          ourOneTimePreKeyPrivateKey = null) {
    try {
      // Validate inputs
      if (!ourIdentityPrivateKey || !ourSignedPreKeyPrivateKey) {
        throw new Error('Missing our private keys');
      }
      if (!theirIdentityPublicKey || !theirSignedPreKeyPublicKey) {
        throw new Error('Missing their public keys');
      }

      // Perform triple Diffie-Hellman (X3DH)
      // CRITICAL: X3DH must compute the SAME shared secrets on both sides:
      // - Initiator (Alice): DH4 = ECDH(Alice_signed_prekey_private, Bob_onetime_prekey_public)
      // - Responder (Bob): DH4 = ECDH(Bob_onetime_prekey_private, Alice_signed_prekey_public)
      // These produce the SAME shared secret due to ECDH commutativity.
      //
      // If ourOneTimePreKeyPrivateKey is provided (responder side), use it.
      // Otherwise, use ourSignedPreKeyPrivateKey (initiator side).
      const role = ourOneTimePreKeyPrivateKey ? 'RESPONDER (Receiver)' : 'INITIATOR (Sender)';
      console.error(`🔑 Starting X3DH key agreement as ${role}...`);
      
      // DH1 = ECDH(ourIdentityPrivate, theirSignedPreKeyPublic)
      // Same on both sides
      const dh1 = await deriveSharedSecret(ourIdentityPrivateKey, theirSignedPreKeyPublicKey);
      console.error(`✅ DH1 = ECDH(ourIdentityPrivate, theirSignedPreKeyPublic): ${dh1.substring(0, 40)}...`);
      
      // DH2 = ECDH(ourSignedPreKeyPrivate, theirIdentityPublic)
      // Same on both sides
      const dh2 = await deriveSharedSecret(ourSignedPreKeyPrivateKey, theirIdentityPublicKey);
      console.error(`✅ DH2 = ECDH(ourSignedPreKeyPrivate, theirIdentityPublic): ${dh2.substring(0, 40)}...`);
      
      // DH3 = ECDH(ourSignedPreKeyPrivate, theirSignedPreKeyPublic)
      // Same on both sides
      const dh3 = await deriveSharedSecret(ourSignedPreKeyPrivateKey, theirSignedPreKeyPublicKey);
      console.error(`✅ DH3 = ECDH(ourSignedPreKeyPrivate, theirSignedPreKeyPublic): ${dh3.substring(0, 40)}...`);
      
      // DH4: Different computation based on role
      // CRITICAL: For responder, we use our OWN one-time pre-key private key (if available)
      // For initiator, we use their one-time pre-key public key (if available)
      let dh4 = null;
      if (ourOneTimePreKeyPrivateKey) {
        // Responder side: DH4 = ECDH(ourOneTimePreKeyPrivate, theirSignedPreKeyPublic)
        // We have our own one-time pre-key private key, use it regardless of their bundle
        dh4 = await deriveSharedSecret(ourOneTimePreKeyPrivateKey, theirSignedPreKeyPublicKey);
        console.error(`✅ DH4 (RESPONDER) = ECDH(ourOneTimePreKeyPrivate, theirSignedPreKeyPublic): ${dh4.substring(0, 40)}...`);
      } else if (theirOneTimePreKeyPublicKey) {
        // Initiator side: DH4 = ECDH(ourSignedPreKeyPrivate, theirOneTimePreKeyPublic)
        // We have their one-time pre-key public key from their bundle
        dh4 = await deriveSharedSecret(ourSignedPreKeyPrivateKey, theirOneTimePreKeyPublicKey);
        console.error(`✅ DH4 (INITIATOR) = ECDH(ourSignedPreKeyPrivate, theirOneTimePreKeyPublic): ${dh4.substring(0, 40)}...`);
      } else {
        // No one-time pre-keys available - X3DH will work with just DH1, DH2, DH3
        // This is still secure, just without the extra forward secrecy from one-time pre-keys
        console.error('⚠️ No one-time pre-key available - DH4 will be null');
        console.error('⚠️ X3DH will work with DH1, DH2, DH3 only (still secure, but less forward secrecy)');
      }

      // Combine shared secrets - convert to ArrayBuffer first, then combine
      // We can't just concatenate base64 strings - need to combine the binary data
      const dh1Buffer = base64ToArrayBuffer(dh1);
      const dh2Buffer = base64ToArrayBuffer(dh2);
      const dh3Buffer = base64ToArrayBuffer(dh3);
      let dh4Buffer = null;
      if (dh4) {
        dh4Buffer = base64ToArrayBuffer(dh4);
      }
      
      // Combine all buffers into one
      // CRITICAL: Order must be consistent - DH1, DH2, DH3, DH4 (if present)
      const totalLength = dh1Buffer.byteLength + dh2Buffer.byteLength + dh3Buffer.byteLength + (dh4Buffer ? dh4Buffer.byteLength : 0);
      const combinedBuffer = new Uint8Array(totalLength);
      let offset = 0;
      
      // Add DH1
      combinedBuffer.set(new Uint8Array(dh1Buffer), offset);
      offset += dh1Buffer.byteLength;
      
      // Add DH2
      combinedBuffer.set(new Uint8Array(dh2Buffer), offset);
      offset += dh2Buffer.byteLength;
      
      // Add DH3
      combinedBuffer.set(new Uint8Array(dh3Buffer), offset);
      offset += dh3Buffer.byteLength;
      
      // Add DH4 (if present)
      if (dh4Buffer) {
        combinedBuffer.set(new Uint8Array(dh4Buffer), offset);
        offset += dh4Buffer.byteLength;
      }
      
      // Convert combined buffer back to base64 for HKDF
      const combinedSecret = arrayBufferToBase64(combinedBuffer.buffer);
      
      console.log('X3DH shared secrets combined:', {
        dh1Length: dh1Buffer.byteLength,
        dh2Length: dh2Buffer.byteLength,
        dh3Length: dh3Buffer.byteLength,
        dh4Length: dh4Buffer ? dh4Buffer.byteLength : 0,
        combinedLength: combinedBuffer.byteLength,
        combinedSecretPrefix: combinedSecret.substring(0, 30) + '...'
      });
      
      // Use empty salt (null) for X3DH - both sides must use the same salt to get same keys
      // In Signal protocol, the salt is typically empty (all zeros) for X3DH key derivation
      const salt = null; // Empty salt - both sides get same keys
      
      // Derive root key and initial chain key
      console.log('Deriving keys with HKDF (using empty salt for X3DH)...');
      const rootKeyMaterial = await hkdf(combinedSecret, salt, 'root-key', 32);
      const chainKeyMaterial = await hkdf(combinedSecret, salt, 'chain-key', 32);
      
      // CRITICAL: These values MUST match on both sender and receiver!
      // (role is already declared above)
      
      // Make these logs SUPER visible - use console.error to ensure they're always shown
      console.error('='.repeat(80));
      console.error(`🔑🔑🔑 X3DH KEY AGREEMENT COMPLETE - ${role} 🔑🔑🔑`);
      console.error('='.repeat(80));
      console.error('⚠️ CRITICAL VALUES - MUST MATCH ON BOTH SIDES ⚠️');
      console.error('chainKey:', chainKeyMaterial);
      console.error('rootKey:', rootKeyMaterial);
      console.error('combinedSecret:', combinedSecret);
      console.error('DH1:', dh1);
      console.error('DH2:', dh2);
      console.error('DH3:', dh3);
      if (dh4) console.error('DH4:', dh4);
      console.error('isResponder:', !!ourOneTimePreKeyPrivateKey);
      console.error('='.repeat(80));
      
      this.rootKey = rootKeyMaterial;
      this.receivingChainKey = chainKeyMaterial;
      this.receivingMessageNumber = 0;
      
      // Store the one-time pre-key public key used (for initiator) so we can include it in first message
      // This helps the receiver identify which key was consumed
      if (theirOneTimePreKeyPublicKey) {
        this.usedOneTimePreKeyPublicKey = theirOneTimePreKeyPublicKey;
        console.error('💾 Stored one-time pre-key public key for inclusion in first message:', theirOneTimePreKeyPublicKey.substring(0, 40) + '...');
      } else {
        console.error('⚠️ No one-time pre-key public key to store - first message will not include it');
        console.error('⚠️ This means receiver will have to guess which key to use (may cause mismatch)');
      }
      
      // Generate our first DH ratchet key pair
      console.log('Generating DH ratchet key pair...');
      await this.generateDHKeyPair();
      
      this.isInitialized = true;
      
      // Final summary - make it VERY visible
      console.error('✅✅✅ SESSION INITIALIZED SUCCESSFULLY ✅✅✅');
      console.error(`Role: ${role}`);
      console.error(`Final receivingChainKey: ${chainKeyMaterial}`);
      console.error(`Final rootKey: ${rootKeyMaterial}`);
      console.error('='.repeat(80));
      return true;
    } catch (error) {
      console.error('Session initialization error:', error);
      console.error('Error details:', {
        hasOurIdentityKey: !!ourIdentityPrivateKey,
        hasOurSignedPreKey: !!ourSignedPreKeyPrivateKey,
        hasTheirIdentityKey: !!theirIdentityPublicKey,
        hasTheirSignedPreKey: !!theirSignedPreKeyPublicKey,
        hasOneTimePreKey: !!theirOneTimePreKeyPublicKey
      });
      return false;
    }
  }

  // Generate new DH key pair for ratcheting
  async generateDHKeyPair() {
    // Import generateKeyPair dynamically
    const { generateKeyPair } = await import('./crypto');
    const keyPair = await generateKeyPair();
    this.ourDHKeyPair = keyPair;
  }

  // Ratchet forward (receive new DH public key)
  async ratchetForward(theirNewDHPublicKey) {
    if (!this.isInitialized) {
      throw new Error('Session not initialized');
    }

    if (!this.rootKey) {
      throw new Error('Root key is null. Cannot ratchet forward.');
    }

    // Generate our DH key pair if we don't have one yet
    if (!this.ourDHKeyPair) {
      await this.generateDHKeyPair();
    }

    // Perform DH with their new key
    const sharedSecret = await deriveSharedSecret(
      this.ourDHKeyPair.privateKey,
      theirNewDHPublicKey
    );

    // Update root key and receiving chain key
    const salt = this.rootKey;
    this.rootKey = await hkdf(sharedSecret, salt, 'root-key', 32);
    this.receivingChainKey = await hkdf(sharedSecret, salt, 'chain-key', 32);
    this.receivingMessageNumber = 0;

    // Store their new DH public key
    this.theirDHPublicKey = theirNewDHPublicKey;
  }

  // Derive message key from chain key
  async deriveMessageKey(chainKey) {
    // Use null salt (empty) for message key derivation - both sides must match
    const messageKey = await hkdf(chainKey, null, 'message-key', 32);
    const nextChainKey = await hkdf(chainKey, null, 'chain-key', 32);
    return { messageKey, nextChainKey };
  }

  // Encrypt message
  async encryptMessage(plaintext) {
    if (!this.isInitialized) {
      throw new Error('Session not initialized');
    }

    if (!this.rootKey) {
      throw new Error('Root key is null. Session may be corrupted.');
    }

    // If we don't have a sending chain, ratchet
    if (!this.sendingChainKey) {
      // Generate our DH key pair (this will be sent with the message)
      await this.generateDHKeyPair();
      
      // For the first message (when we don't have their DH key yet),
      // use the receiving chain key as the sending chain key
      // This works because both sides have the same receiving chain key from X3DH
      if (!this.theirDHPublicKey) {
        // First message - use receiving chain key as sending chain key
        // CRITICAL: Must be exact same key string, not a copy
        // Both sides have this from X3DH initialization - MUST match exactly
        if (!this.receivingChainKey) {
          throw new Error('Receiving chain key is null. Cannot create sending chain for first message.');
        }
        this.sendingChainKey = this.receivingChainKey; // Use same key for first message
        this.sendingMessageNumber = 0;
        console.error('🚀🚀🚀 FIRST MESSAGE ENCRYPTION (SENDER SIDE) 🚀🚀🚀');
        console.error('Using receivingChainKey as sendingChainKey for first message:');
        console.error('receivingChainKey (from X3DH):', this.receivingChainKey);
        console.error('rootKey (from X3DH):', this.rootKey);
        console.error('This key MUST match the receiver\'s receivingChainKey!');
        console.error('='.repeat(80));
      } else {
        // We have their DH key - ratchet forward and derive from shared secret
        await this.ratchetForward(this.theirDHPublicKey);
        const salt = this.rootKey;
        const dhSecret = await deriveSharedSecret(this.ourDHKeyPair.privateKey, this.theirDHPublicKey);
        this.sendingChainKey = await hkdf(dhSecret, salt, 'chain-key', 32);
        this.sendingMessageNumber = 0;
      }
    }

    // Validate sending chain key
    if (!this.sendingChainKey) {
      throw new Error('Sending chain key is null. Cannot encrypt message.');
    }

    // Derive message key
    const { messageKey, nextChainKey } = await this.deriveMessageKey(this.sendingChainKey);
    
    console.error('🔐 ENCRYPTION (SENDER):');
    console.error('sendingChainKey used:', this.sendingChainKey);
    console.error('messageKey derived:', messageKey);
    console.error('messageNumber:', this.sendingMessageNumber);
    console.error('plaintextLength:', plaintext.length);
    console.error('Expected: Receiver must use same receivingChainKey and derive same messageKey!');
    console.error('='.repeat(80));
    
    this.sendingChainKey = nextChainKey;
    this.sendingMessageNumber++;

    // Encrypt message
    const { ciphertext, iv } = await encryptAESGCM(plaintext, messageKey);
    
    console.error('✅✅✅ MESSAGE ENCRYPTED SUCCESSFULLY (SENDER) ✅✅✅');
    console.error('ciphertext:', ciphertext);
    console.error('iv:', iv);
    console.error('messageKey (used for encryption):', messageKey);
    console.error('messageNumber:', this.sendingMessageNumber - 1);
    console.error('='.repeat(80));

    const messagePacket = {
      ciphertext,
      iv,
      dhPublicKey: this.ourDHKeyPair.publicKey,
      messageNumber: this.sendingMessageNumber - 1,
      previousChainLength: this.receivingMessageNumber
    };
    
    // For the first message, include the one-time pre-key public key we used
    // This allows the receiver to match it with their private key pool
    if (this.sendingMessageNumber === 1) {
      if (this.usedOneTimePreKeyPublicKey) {
        messagePacket.oneTimePreKeyPublicKey = this.usedOneTimePreKeyPublicKey;
        console.error('📦 Including one-time pre-key public key in first message for receiver to match');
        console.error('One-time pre-key public key:', this.usedOneTimePreKeyPublicKey);
        console.error('Receiver can use this to find the matching private key in their pool');
      } else {
        console.error('❌❌❌ WARNING: First message but NO one-time pre-key to include! ❌❌❌');
        console.error('This means receiver will have to guess which key to use - may cause key mismatch!');
        console.error('Check sender\'s X3DH logs - was DH4 computed? Was one-time pre-key in bundle?');
      }
    }
    
    return messagePacket;
  }

  // Decrypt message
  async decryptMessage(messagePacket) {
    if (!this.isInitialized) {
      throw new Error('Session not initialized');
    }

    if (!this.rootKey) {
      throw new Error('Root key is null. Session may be corrupted.');
    }

    const { ciphertext, iv, dhPublicKey, messageNumber, previousChainLength } = messagePacket;

    // Validate all required fields are present
    if (!ciphertext || !iv) {
      throw new Error(`Invalid message packet: missing ciphertext or IV. Packet: ${JSON.stringify({
        hasCiphertext: !!ciphertext,
        hasIV: !!iv,
        hasDhPublicKey: !!dhPublicKey,
        messageNumber: messageNumber
      })}`);
    }
    
    console.log('📦 Message packet received:', {
      ciphertext: ciphertext, // Full ciphertext for comparison
      iv: iv, // Full IV for comparison
      dhPublicKey: dhPublicKey ? dhPublicKey.substring(0, 30) + '...' : 'null',
      messageNumber: messageNumber,
      ciphertextLength: ciphertext.length,
      ivLength: iv.length
    });

    // IMPORTANT: For the first message, we must decrypt BEFORE ratcheting
    // because the message was encrypted with the receiving chain key from X3DH
    const isFirstMessage = !this.theirDHPublicKey && dhPublicKey;

    // Validate receiving chain key (should exist from X3DH initialization)
    if (!this.receivingChainKey) {
      throw new Error('Receiving chain key is null. Cannot decrypt message.');
    }

    // For the first message, receivingMessageNumber MUST be 0
    if (isFirstMessage) {
      if (this.receivingMessageNumber !== 0) {
        console.warn(`Resetting receivingMessageNumber from ${this.receivingMessageNumber} to 0 for first message`);
        this.receivingMessageNumber = 0;
      }
      console.error('🔓🔓🔓 FIRST MESSAGE DECRYPTION (RECEIVER SIDE) 🔓🔓🔓');
      console.error('Using X3DH receiving chain key for decryption:');
      console.error('receivingChainKey (from X3DH):', this.receivingChainKey);
      console.error('rootKey (from X3DH):', this.rootKey);
      console.error('This key MUST match the sender\'s receivingChainKey (which they used as sendingChainKey)!');
      console.error('='.repeat(80));
    }

    // Use current receiving chain key for decryption (don't ratchet yet!)
    let chainKey = this.receivingChainKey;
    console.log('Decryption state:', {
      messageNumber,
      receivingMessageNumber: this.receivingMessageNumber,
      hasChainKey: !!chainKey,
      isFirstMessage: !!isFirstMessage // Ensure boolean in log
    });

    // Advance chain to message number if needed
    // Don't modify this.receivingMessageNumber until after we derive the key
    let tempMsgNum = this.receivingMessageNumber;
    while (tempMsgNum < messageNumber) {
      const { nextChainKey } = await this.deriveMessageKey(chainKey);
      chainKey = nextChainKey;
      tempMsgNum++;
    }

    // Derive message key from the chain key
    const { messageKey, nextChainKey } = await this.deriveMessageKey(chainKey);
    
    if (!messageKey) {
      throw new Error('Failed to derive message key. Cannot decrypt message.');
    }
    
    console.error('🔓 DECRYPTION ATTEMPT (RECEIVER):');
    console.error('receivingChainKey used:', chainKey);
    console.error('messageKey derived:', messageKey);
    console.error('messageNumber:', messageNumber);
    console.error('ciphertext:', ciphertext);
    console.error('iv:', iv);
    console.error('Expected: These MUST match the sender\'s values exactly!');
    console.error('='.repeat(80));

    // Decrypt message FIRST (before updating chain state)
    let plaintext;
    try {
      plaintext = await decryptAESGCM(ciphertext, messageKey, iv);
      console.log('Decryption successful!');
      
      // Only update chain state AFTER successful decryption
      this.receivingChainKey = nextChainKey;
      this.receivingMessageNumber = messageNumber + 1;
    } catch (error) {
      const errorMsg = error.message || error.toString() || 'Unknown error';
      console.error('Decryption failed:', {
        error: errorMsg,
        errorName: error.name,
        messageNumber,
        receivingMessageNumber: this.receivingMessageNumber,
        hasChainKey: !!chainKey,
        hasMessageKey: !!messageKey,
        isFirstMessage: !!isFirstMessage, // Ensure boolean
        theirDHPublicKey: this.theirDHPublicKey ? 'present' : 'null',
        dhPublicKey: dhPublicKey ? 'present' : 'null'
      });
      throw new Error('Decryption failed: ' + errorMsg);
    }

    // AFTER successful decryption, ratchet forward if this is a new DH key
    if (isFirstMessage && dhPublicKey) {
      // This is the first message - ratchet forward for future messages
      await this.ratchetForward(dhPublicKey);
    } else if (dhPublicKey && dhPublicKey !== this.theirDHPublicKey) {
      // Subsequent ratchet
      await this.ratchetForward(dhPublicKey);
    }

    return plaintext;
  }

  // Get session state (for persistence)
  getState() {
    return {
      rootKey: this.rootKey,
      sendingChainKey: this.sendingChainKey,
      sendingMessageNumber: this.sendingMessageNumber,
      receivingChainKey: this.receivingChainKey,
      receivingMessageNumber: this.receivingMessageNumber,
      theirDHPublicKey: this.theirDHPublicKey,
      theirIdentityPublicKey: this.theirIdentityPublicKey, // Store for restoration
      isInitialized: this.isInitialized
    };
  }

  // Restore session state
  restoreState(state) {
    try {
      // Validate state has required fields
      if (!state || typeof state !== 'object') {
        throw new Error('Invalid session state');
      }
      
      this.rootKey = state.rootKey || null;
      this.sendingChainKey = state.sendingChainKey || null;
      this.sendingMessageNumber = state.sendingMessageNumber || 0;
      this.receivingChainKey = state.receivingChainKey || null;
      this.receivingMessageNumber = state.receivingMessageNumber || 0;
      this.theirDHPublicKey = state.theirDHPublicKey || null;
      this.theirIdentityPublicKey = state.theirIdentityPublicKey || this.theirIdentityPublicKey; // Restore if available
      this.isInitialized = state.isInitialized || false;
      
      // Validate base64 strings if present
      const base64Fields = ['rootKey', 'sendingChainKey', 'receivingChainKey', 'theirDHPublicKey'];
      for (const field of base64Fields) {
        if (this[field] && typeof this[field] === 'string') {
          // Quick validation - base64 strings should only contain valid characters
          if (!/^[A-Za-z0-9+/=]*$/.test(this[field])) {
            console.warn(`Invalid base64 in ${field}, clearing session`);
            this.isInitialized = false;
            return;
          }
        }
      }
    } catch (error) {
      console.error('Failed to restore session state:', error);
      this.isInitialized = false;
    }
  }
}

export { DoubleRatchetSession };
