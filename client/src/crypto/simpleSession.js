import {
  generateKeyPair,
  deriveSharedSecret,
  hkdf,
  encryptAESGCM,
  decryptAESGCM,
  arrayBufferToBase64
} from './crypto';

class SimpleSession {
  constructor(myPrivateKey, theirPublicKey) {
    this.myPrivateKey = myPrivateKey;
    this.theirPublicKey = theirPublicKey;
    this.sharedSecret = null;
    this.encryptionKey = null;
    this.isInitialized = false;
  }

  async initializeSession(theirPublicKey) {
    try {
      console.log('Initializing simple session with ECDH...');
      
      this.sharedSecret = await deriveSharedSecret(
        this.myPrivateKey,
        theirPublicKey
      );
      
      console.log('Shared secret derived:', this.sharedSecret.substring(0, 40) + '...');
      
      this.encryptionKey = await hkdf(this.sharedSecret, null, 'encryption-key', 32);
      
      console.log('Encryption key derived:', this.encryptionKey.substring(0, 40) + '...');
      console.log('Session initialized successfully!');
      
      this.isInitialized = true;
      return true;
    } catch (error) {
      console.error('Session initialization failed:', error);
      return false;
    }
  }

  async encryptMessage(plaintext) {
    if (!this.isInitialized || !this.encryptionKey) {
      throw new Error('Session not initialized');
    }

    try {
      console.log('Encrypting message...');
      const { ciphertext, iv } = await encryptAESGCM(plaintext, this.encryptionKey);
      console.log('Message encrypted successfully');
      
      return {
        ciphertext,
        iv
      };
    } catch (error) {
      console.error('Encryption failed:', error);
      throw error;
    }
  }

  async decryptMessage(messagePacket) {
    if (!this.isInitialized || !this.encryptionKey) {
      throw new Error('Session not initialized');
    }

    const { ciphertext, iv } = messagePacket;

    if (!ciphertext || !iv) {
      throw new Error('Invalid message packet: missing ciphertext or iv');
    }

    try {
      console.log('Decrypting message...');
      const plaintext = await decryptAESGCM(ciphertext, this.encryptionKey, iv);
      console.log('Message decrypted successfully');
      
      return plaintext;
    } catch (error) {
      console.error('Decryption failed:', error);
      throw error;
    }
  }

  getState() {
    return {
      theirIdentityPublicKey: this.theirPublicKey,
      isInitialized: this.isInitialized
    };
  }

  async restoreState(state) {
    this.theirPublicKey = state.theirIdentityPublicKey;
    this.isInitialized = state.isInitialized;
    
    if (this.theirPublicKey && !this.isInitialized) {
      await this.initializeSession(this.theirPublicKey);
    }
  }
}

export default SimpleSession;
