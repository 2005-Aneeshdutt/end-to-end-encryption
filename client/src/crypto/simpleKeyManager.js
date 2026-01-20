import { generateKeyPair } from './crypto';
import SimpleSession from './simpleSession';

class SimpleKeyManager {
  constructor() {
    this.identityKeyPair = null;
    this.sessions = new Map();
  }

  async initialize() {
    console.log('Generating identity key pair...');
    this.identityKeyPair = await generateKeyPair();
    console.log('Identity key pair generated');
  }

  getKeysForUpload() {
    return {
      identityPublicKey: this.identityKeyPair.publicKey
    };
  }

  async getOrCreateSession(userId, theirPublicKey) {
    if (this.sessions.has(userId)) {
      const existingSession = this.sessions.get(userId);
      if (existingSession.isInitialized) {
        return existingSession;
      }
    }

    console.log(`Creating session for ${userId}...`);
    const session = new SimpleSession(
      this.identityKeyPair.privateKey,
      theirPublicKey
    );

    const initSuccess = await session.initializeSession(theirPublicKey);
    
    if (!initSuccess) {
      throw new Error('Failed to initialize session');
    }

    this.sessions.set(userId, session);
    this.saveSessions();
    
    console.log(`Session created for ${userId}`);
    return session;
  }

  getSession(userId) {
    return this.sessions.get(userId);
  }

  saveSessions() {
    const sessionsData = {};
    this.sessions.forEach((session, userId) => {
      sessionsData[userId] = session.getState();
    });

    localStorage.setItem('simple_sessions', JSON.stringify(sessionsData));
    localStorage.setItem('simple_identity_key', this.identityKeyPair.privateKey);
  }

  async loadSessions() {
    try {
      const identityKeyPrivate = localStorage.getItem('simple_identity_key');
      
      if (identityKeyPrivate) {
        this.identityKeyPair = { privateKey: identityKeyPrivate };
        
        const sessionsData = localStorage.getItem('simple_sessions');
        if (sessionsData) {
          const sessions = JSON.parse(sessionsData);
          for (const userId of Object.keys(sessions)) {
            try {
              const sessionState = sessions[userId];
              const session = new SimpleSession(
                this.identityKeyPair.privateKey,
                sessionState.theirIdentityPublicKey
              );
              await session.restoreState(sessionState);
              this.sessions.set(userId, session);
              console.log(`Restored session for ${userId} from localStorage`);
            } catch (error) {
              console.error(`Failed to restore session for ${userId}:`, error);
            }
          }
        }
      }
    } catch (error) {
      console.error('Failed to load sessions:', error);
    }
  }

  removeSession(userId) {
    this.sessions.delete(userId);
    this.saveSessions();
  }
}

export default SimpleKeyManager;
