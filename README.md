# End-to-End Encrypted Messaging System

End-to-end encrypted messaging system with client-side encryption. The server never has access to message content - all encryption and decryption happens client-side.

## Architecture Overview

### System Components

1. **Client (React Web App)**
   - Handles all cryptographic operations
   - Manages keys and sessions
   - Provides user interface for messaging

2. **Backend Server (Node.js)**
   - Key Distribution Service: Stores and distributes public keys
   - Messaging Relay Service: Relays encrypted message packets via WebSocket
   - Never decrypts or stores private keys

### Cryptographic Architecture

The system implements a simplified encryption design with:

- **ECDH Key Exchange**: Simple Diffie-Hellman key exchange using identity keys
- **AES-GCM Encryption**: Authenticated encryption for message content
- **HKDF Key Derivation**: Secure key derivation from shared secrets

## Protocol Explanation

### Phase 1: User Registration

When a user registers:
1. Client generates identity key pair (ECDH P-256)
2. Client uploads public key to server (private key never leaves client)

**Cryptographic Flow:**
```
Client generates:
- Identity Key Pair (IK_A, ik_A)

Client uploads to server:
- IK_A (public key only)
```

### Phase 2: Key Distribution

Server stores and distributes public keys:
- Identity public keys only

**API Endpoints:**
- `GET /api/keys/prekey-bundle/:userId` - Retrieve identity public key for session establishment

### Phase 3: Session Establishment

When Alice wants to message Bob:

1. Alice fetches Bob's identity public key from server
2. Alice performs simple ECDH key exchange:
   - SharedSecret = ECDH(Alice_private, Bob_public)
3. Alice derives encryption key: EncryptionKey = HKDF(SharedSecret, "encryption-key")
4. Alice creates session with derived encryption key

**Cryptographic Flow:**
```
Alice fetches: {IK_B} from server

Simple ECDH:
  SharedSecret = ECDH(ik_A, IK_B)
  EncryptionKey = HKDF(SharedSecret, null, "encryption-key", 32)
```

### Phase 4: Message Encryption/Decryption

**Message Encryption:**
1. Encrypt message with AES-GCM using derived encryption key
2. Send encrypted packet (ciphertext + IV) via WebSocket

**Message Decryption:**
1. Receive encrypted packet
2. Decrypt message with AES-GCM using same encryption key

**Encryption Process:**
```
Sending:
  Encrypt(message, EncryptionKey) -> {ciphertext, iv}
  Send via WebSocket

Receiving:
  Receive {ciphertext, iv}
  Decrypt(ciphertext, EncryptionKey, iv) -> message
```

## Folder Structure

```
.
├── server/
│   ├── index.js                 # Main server with WebSocket
│   ├── database/
│   │   └── db.js                # In-memory database
│   ├── routes/
│   │   ├── keyDistribution.js   # Key distribution APIs
│   │   ├── messaging.js         # Messaging APIs
│   │   └── groups.js            # Group management APIs
│   └── package.json
├── client/
│   ├── src/
│   │   ├── crypto/
│   │   │   ├── crypto.js        # Cryptographic primitives
│   │   │   ├── simpleSession.js # Simple session management
│   │   │   ├── simpleKeyManager.js # Key management
│   │   │   └── groupCrypto.js   # Group cryptography
│   │   ├── components/
│   │   │   └── GroupChat.js     # Group chat component
│   │   ├── App.js               # Main React component
│   │   ├── App.css
│   │   └── index.js
│   ├── public/
│   │   └── index.html
│   └── package.json
├── tests/
│   └── security-tests.js        # Security testing scripts
├── README.md
└── package.json
```

## How to Run

### Prerequisites
- Node.js 16+ installed
- npm or yarn

### Installation

1. Install root dependencies:
```bash
npm install
```

2. Install server dependencies:
```bash
cd server
npm install
cd ..
```

3. Install client dependencies:
```bash
cd client
npm install
cd ..
```

### Running the Application

**Option 1: Run both server and client together**
```bash
npm run dev
```

**Option 2: Run separately**

Terminal 1 (Server):
```bash
cd server
npm start
```

Terminal 2 (Client):
```bash
cd client
npm start
```

The server will run on `http://localhost:5000`
The client will run on `http://localhost:3000`

### Testing

Run security tests:
```bash
cd tests
node security-tests.js
```

## Usage

1. **Register Users:**
   - Open two browser windows/tabs
   - Register User 1: Enter user ID and username, click Register
   - Register User 2: Enter different user ID and username, click Register

2. **Send Messages:**
   - In User 1's window: Enter User 2's ID in recipient field
   - Type a message and send
   - User 2 will receive the encrypted message and decrypt it automatically

3. **Group Chat:**
   - Switch to Group Chat tab
   - Create or join groups
   - Members can send encrypted group messages

## Security Features

### End-to-End Encryption
- All messages encrypted client-side before sending
- Server only sees encrypted ciphertext
- Server cannot decrypt messages

### Authentication
- Message authentication via AES-GCM
- Ensures message integrity and authenticity

### Server Security
- Server never sees private keys
- Server never decrypts messages
- Server only relays encrypted packets

## Security Notes

### What This System Provides
- End-to-end encryption (server never sees plaintext)
- Authenticated encryption (AES-GCM provides integrity)
- Secure key exchange (ECDH)

### What This System Does NOT Provide
- Forward secrecy (if key is compromised, all messages can be decrypted)
- Post-compromise security (no key rotation)
- Perfect forward secrecy (same key used for all messages in a session)

## Security Assumptions

1. **Web Crypto API Security**: Assumes browser's Web Crypto API is secure
2. **Transport Security**: HTTPS/WSS should be used in production
3. **Key Storage**: Client-side key storage (localStorage) is vulnerable to XSS
4. **Server Trust**: Server is trusted for key distribution but not message content
5. **Network**: Assumes secure transport layer (TLS) in production

## Limitations

1. **In-Memory Database**: Server uses in-memory storage (use PostgreSQL/MongoDB in production)
2. **Key Storage**: localStorage is not ideal for production (consider secure storage)
3. **No Message Persistence**: Messages not persisted on server (add if needed)
4. **Simplified Encryption**: Uses basic ECDH + AES-GCM (no forward secrecy)

## Production Considerations

1. Use proper database (PostgreSQL, MongoDB)
2. Implement secure key storage (Web Crypto KeyStore, hardware security modules)
3. Add message persistence with encryption
4. Implement proper error handling and logging
5. Add rate limiting and DDoS protection
6. Use HTTPS/WSS in production
7. Implement proper session management
8. Add message deletion and expiration
9. Implement proper group management UI
10. Add message delivery receipts and read receipts

## License

MIT
