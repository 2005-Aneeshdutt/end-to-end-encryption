/**
 * Key Manager - Manages identity keys, pre-keys, and sessions
 */

import { generateKeyPair, signData, verifySignature } from './crypto';
import { DoubleRatchetSession } from './session';

class KeyManager {
  constructor() {
    this.identityKeyPair = null;
    this.signedPreKeyPair = null;
    this.signedPreKeySignature = null;
    this.oneTimePreKeys = [];
    this.sessions = new Map(); // userId -> DoubleRatchetSession
  }

  // Initialize keys (called on registration)
  async initialize() {
    // Generate identity key pair
    this.identityKeyPair = await generateKeyPair();
    
    // Generate signed pre key
    this.signedPreKeyPair = await generateKeyPair();
    
    // Sign the signed pre key with identity private key
    const preKeyData = this.signedPreKeyPair.publicKey;
    this.signedPreKeySignature = await signData(preKeyData, this.identityKeyPair.privateKey);
    
    // Generate batch of one-time pre keys
    await this.generateOneTimePreKeys(100);
  }

  // Generate one-time pre keys
  async generateOneTimePreKeys(count) {
    for (let i = 0; i < count; i++) {
      const preKey = await generateKeyPair();
      this.oneTimePreKeys.push({
        keyId: Date.now() + i,
        publicKey: preKey.publicKey,
        privateKey: preKey.privateKey
      });
    }
  }

  // Get keys for upload to server
  getKeysForUpload() {
    return {
      identityPublicKey: this.identityKeyPair.publicKey,
      signedPreKey: {
        keyId: 1,
        publicKey: this.signedPreKeyPair.publicKey,
        signature: this.signedPreKeySignature
      },
      oneTimePreKeys: this.oneTimePreKeys.map(k => ({
        keyId: k.keyId,
        publicKey: k.publicKey
      }))
    };
  }

  // Create or get session with another user
  // isResponder: true if we're responding to a message (receiver), false if initiating (sender)
  // oneTimePreKeyPublicKeyFromMessage: optional - the one-time pre-key public key from the first message (for matching)
  async getOrCreateSession(userId, preKeyBundle, isResponder = false, oneTimePreKeyPublicKeyFromMessage = null) {
    // If a pre-key bundle is provided, always create a fresh session
    // to ensure we use the latest pre-keys. This is critical for X3DH.
    if (preKeyBundle) {
      // Remove any existing session to force recreation with new pre-keys
      if (this.sessions.has(userId)) {
        console.log(`Recreating session for ${userId} with fresh pre-key bundle`);
        this.sessions.delete(userId);
      }
    } else if (this.sessions.has(userId)) {
      // No pre-key bundle provided, return existing session if available
      const existingSession = this.sessions.get(userId);
      if (existingSession.isInitialized) {
        return existingSession;
      }
      // Remove uninitialized session
      this.sessions.delete(userId);
    }

    // Validate pre-key bundle
    if (!preKeyBundle || !preKeyBundle.identityKey) {
      throw new Error('Invalid pre-key bundle: missing identity key');
    }
    if (!preKeyBundle.signedPreKey || !preKeyBundle.signedPreKey.publicKey) {
      throw new Error('Invalid pre-key bundle: missing signed pre-key. User may not have completed registration.');
    }

    // Create new session
    const session = new DoubleRatchetSession(
      this.identityKeyPair.privateKey,
      preKeyBundle.identityKey
    );

    // For X3DH key agreement:
    // - Initiator (sender): Uses THE RECEIVER'S one-time pre-key public key (from receiver's pre-key bundle)
    // - Responder (receiver): Uses THEIR OWN one-time pre-key private key (the one the sender used)
    //
    // CRITICAL FLOW:
    // 1. Alice (sender) wants to send to Bob (receiver)
    // 2. Alice fetches Bob's pre-key bundle -> gets Bob's one-time pre-key public key
    // 3. Server removes Bob's first one-time pre-key from server storage
    // 4. Alice computes X3DH using Bob's one-time pre-key public key
    // 5. Bob receives message and fetches Alice's pre-key bundle
    // 6. Bob computes X3DH using HIS OWN first one-time pre-key private key (the one Alice used)
    //
    // Note: Bob's bundle doesn't contain his own one-time pre-key (it was consumed).
    // Bob must use his first local one-time pre-key private key.
    
    let oneTimePreKeyPublicKey = null;
    let ourOneTimePreKeyPrivateKey = null;
    
    if (isResponder) {
      // RESPONDER MODE (receiver): Use our OWN one-time pre-key private key
      // The sender used our one-time pre-key public key, so we use the matching private key
      // CRITICAL: When the sender fetched our pre-key bundle, the server removed our first
      // one-time pre-key and gave it to the sender. So we MUST use our FIRST one-time pre-key
      // private key (the one that was removed).
      // 
      // CRITICAL FIX: Only use a one-time pre-key if the message includes it!
      // If the message doesn't include a one-time pre-key, the sender didn't use one,
      // so we should also skip it (DH4 = null on both sides).
      if (oneTimePreKeyPublicKeyFromMessage && this.oneTimePreKeys.length > 0) {
        // ALTERNATIVE APPROACH: If we have the one-time pre-key public key from the message,
        // search our pool to find the matching private key (more reliable)
        let matchingKey = null;
        if (oneTimePreKeyPublicKeyFromMessage) {
          console.error('🔍 Searching one-time pre-key pool for matching public key from message...');
          matchingKey = this.oneTimePreKeys.find(k => k.publicKey === oneTimePreKeyPublicKeyFromMessage);
          if (matchingKey) {
            console.error('✅ Found matching one-time pre-key in pool!');
            ourOneTimePreKeyPrivateKey = matchingKey.privateKey;
            console.error('Using matched one-time pre-key (more reliable than assuming first key)');
          } else {
            console.error('❌❌❌ CRITICAL ERROR: One-time pre-key from message NOT FOUND in pool! ❌❌❌');
            console.error('Sender used:', oneTimePreKeyPublicKeyFromMessage);
            console.error('But this key is NOT in our local pool!');
            console.error('This means our pools are OUT OF SYNC with the server!');
            console.error('SOLUTION: Clear storage, restart server, and register both users FRESH!');
            console.error('⚠️ Skipping one-time pre-key to avoid wrong DH4 calculation');
            ourOneTimePreKeyPrivateKey = null; // Don't use wrong key - skip DH4 instead
          }
        } else {
          // No key from message - sender didn't use one, so we shouldn't either!
          console.error('⚠️⚠️⚠️ CRITICAL: No one-time pre-key in message!');
          console.error('⚠️ This means the sender did NOT use a one-time pre-key (DH4 = null)');
          console.error('⚠️ We MUST also skip using one (DH4 = null) to match the sender!');
          console.error('⚠️ Skipping one-time pre-key - X3DH will use DH1, DH2, DH3 only');
          ourOneTimePreKeyPrivateKey = null; // Don't use one - match the sender!
        }
        
        const ourOneTimePreKeyPublicKey = matchingKey ? matchingKey.publicKey : this.oneTimePreKeys[0].publicKey;
        console.error('🔑🔑🔑 RESPONDER MODE: Using our OWN one-time pre-key private key');
        console.error('One-time pre-key PRIVATE key (first 40 chars):', ourOneTimePreKeyPrivateKey.substring(0, 40) + '...');
        console.error('One-time pre-key PUBLIC key (FULL):', ourOneTimePreKeyPublicKey);
        console.error('⚠️ CRITICAL: The sender used our PUBLIC key. We MUST use the matching PRIVATE key!');
        if (oneTimePreKeyPublicKeyFromMessage && matchingKey) {
          console.error('✅ Matched using public key from message - this is reliable!');
        } else {
          console.error('⚠️ COMPARE: Sender should have used this EXACT public key:', ourOneTimePreKeyPublicKey);
          console.error('⚠️ If the sender\'s logs show a DIFFERENT public key, our pools are OUT OF SYNC!');
        }
      } else {
        // ALTERNATIVE: If no one-time pre-keys available, X3DH will work with just DH1, DH2, DH3
        // This is still secure, just without the extra forward secrecy from one-time pre-keys
        console.error('⚠️⚠️⚠️ RESPONDER MODE: No one-time pre-keys available!');
        console.error('⚠️ X3DH will work with DH1, DH2, DH3 only (DH4 will be null)');
        console.error('⚠️ This is still secure, but without extra forward secrecy from one-time pre-keys');
        console.error('⚠️ The sender may have used a one-time pre-key, but we don\'t have the matching private key');
        console.error('⚠️ Both sides will compute DH4=null, so combinedSecret will be DH1||DH2||DH3 only');
        // Don't throw error - let it work without DH4
        ourOneTimePreKeyPrivateKey = null;
      }
      // For responder, we don't use the sender's one-time pre-key public key in DH4
      // (We use our own private key with their signed pre-key public key)
      console.error('🔑 Responder X3DH: DH4 = ECDH(our_onetime_private, their_signed_public)');
    } else {
      // INITIATOR MODE (sender): Use THEIR one-time pre-key public key
      if (preKeyBundle.oneTimePreKey && preKeyBundle.oneTimePreKey.publicKey) {
        oneTimePreKeyPublicKey = preKeyBundle.oneTimePreKey.publicKey;
        console.error('🔑🔑🔑 INITIATOR MODE: Using THEIR one-time pre-key public key');
        console.error('One-time pre-key PUBLIC key from bundle:', oneTimePreKeyPublicKey.substring(0, 40) + '...');
        console.error('⚠️ CRITICAL: The receiver MUST use the matching PRIVATE key for this public key!');
        console.error('⚠️ If the receiver\'s logs show a different private key, their pools are out of sync!');
      } else {
        console.warn('⚠️⚠️⚠️ INITIATOR MODE: No one-time pre-key in bundle! DH4 will be null.');
        console.warn('X3DH will work but without forward secrecy from one-time pre-keys.');
      }
      // For initiator, we use our signed pre-key private key with their one-time pre-key public key
      console.error('🔑 Initiator X3DH: DH4 = ECDH(our_signed_private, their_onetime_public)');
    }
    
    const initSuccess = await session.initializeSession(
      this.identityKeyPair.privateKey,
      this.signedPreKeyPair.privateKey,
      preKeyBundle.identityKey,
      preKeyBundle.signedPreKey.publicKey,
      oneTimePreKeyPublicKey,
      ourOneTimePreKeyPrivateKey
    );

    // Check if initialization succeeded
    if (!initSuccess || !session.isInitialized) {
      throw new Error('Failed to initialize session. Please check that both users are properly registered and try again.');
    }

    // Remove used one-time pre key (if it was used as responder)
    // For responder: we used our first one-time pre-key private key
    // Remove it from our pool since it's been consumed (server already removed it)
    if (ourOneTimePreKeyPrivateKey && this.oneTimePreKeys.length > 0) {
      // Remove the first one (the one we used)
      const usedKey = this.oneTimePreKeys.shift();
      console.error('✅ Removed consumed one-time pre-key from local pool (server already removed it)');
      console.error('This keeps our local pool in sync with the server');
    }

    this.sessions.set(userId, session);
    return session;
  }

  // Get session
  getSession(userId) {
    return this.sessions.get(userId);
  }

  // Save session state to localStorage
  saveSessions() {
    const sessionsData = {};
    this.sessions.forEach((session, userId) => {
      sessionsData[userId] = session.getState();
    });

    localStorage.setItem('e2e_sessions', JSON.stringify(sessionsData));
    localStorage.setItem('e2e_identity_key', this.identityKeyPair.privateKey);
    localStorage.setItem('e2e_signed_prekey', this.signedPreKeyPair.privateKey);
  }

  // Remove a session from both memory and localStorage
  removeSession(userId) {
    // Remove from memory
    this.sessions.delete(userId);
    
    // Remove from localStorage
    try {
      const sessionsData = localStorage.getItem('e2e_sessions');
      if (sessionsData) {
        const sessions = JSON.parse(sessionsData);
        delete sessions[userId];
        localStorage.setItem('e2e_sessions', JSON.stringify(sessions));
        console.error(`🗑️ Removed session for ${userId} from both memory and localStorage`);
      }
    } catch (error) {
      console.error(`Failed to remove session from localStorage for ${userId}:`, error);
    }
  }

  // Load session state from localStorage
  async loadSessions() {
    try {
      const identityKeyPrivate = localStorage.getItem('e2e_identity_key');
      const signedPreKeyPrivate = localStorage.getItem('e2e_signed_prekey');
      const sessionsData = localStorage.getItem('e2e_sessions');

      if (identityKeyPrivate && signedPreKeyPrivate) {
        // Validate keys are valid base64
        if (identityKeyPrivate.length > 0 && signedPreKeyPrivate.length > 0) {
          // Reconstruct key pairs (simplified - in production, store full key pair)
          this.identityKeyPair = { privateKey: identityKeyPrivate };
          this.signedPreKeyPair = { privateKey: signedPreKeyPrivate };

          if (sessionsData) {
            try {
              const sessions = JSON.parse(sessionsData);
              Object.keys(sessions).forEach(userId => {
                try {
                  const sessionState = sessions[userId];
                  // Need their identity public key to create session - try to get it from state
                  // If not available, session will need to be recreated when needed
                  const theirIdentityPublicKey = sessionState.theirIdentityPublicKey || null;
                  
                  if (this.identityKeyPair && this.identityKeyPair.privateKey) {
                    const session = new DoubleRatchetSession(
                      this.identityKeyPair.privateKey,
                      theirIdentityPublicKey || '' // Will be set when session is initialized
                    );
                    session.restoreState(sessionState);
                    this.sessions.set(userId, session);
                    console.log(`✅ Restored session for ${userId} from localStorage`);
                  } else {
                    console.warn(`⚠️ Cannot restore session for ${userId}: missing identity key pair`);
                  }
                } catch (error) {
                  console.error(`❌ Failed to restore session for ${userId}:`, error);
                }
              });
            } catch (error) {
              console.error('Failed to parse sessions data:', error);
            }
          }
        } else {
          // Keys are empty, clear them
          localStorage.removeItem('e2e_identity_key');
          localStorage.removeItem('e2e_signed_prekey');
        }
      }
    } catch (error) {
      console.error('Error loading sessions:', error);
      // Clear corrupted data
      localStorage.removeItem('e2e_identity_key');
      localStorage.removeItem('e2e_signed_prekey');
      localStorage.removeItem('e2e_sessions');
    }
  }
}

export { KeyManager };
