import React, { useState, useEffect } from 'react';
import io from 'socket.io-client';
import axios from 'axios';
import SimpleKeyManager from './crypto/simpleKeyManager.js';
import GroupChat from './components/GroupChat';
import './App.css';

const API_URL = process.env.REACT_APP_API_URL || 'http://localhost:5000/api';
const WS_URL = process.env.REACT_APP_WS_URL || 'http://localhost:5000';

function App() {
  const [keyManager, setKeyManager] = useState(null);
  const [userId, setUserId] = useState('');
  const [username, setUsername] = useState('');
  const [isRegistered, setIsRegistered] = useState(false);
  const [socket, setSocket] = useState(null);
  const [recipientId, setRecipientId] = useState('');
  const [message, setMessage] = useState('');
  const [messages, setMessages] = useState([]);
  const [connectedUsers, setConnectedUsers] = useState([]);
  const [activeTab, setActiveTab] = useState('direct');

  useEffect(() => {
    const initKeyManager = async () => {
      try {
        const km = new SimpleKeyManager();
        await km.loadSessions();
        if (!km.identityKeyPair || !km.identityKeyPair.privateKey) {
          localStorage.removeItem('simple_identity_key');
          localStorage.removeItem('simple_sessions');
          await km.initialize();
        }
        setKeyManager(km);
      } catch (error) {
        console.error('Failed to initialize key manager:', error);
        localStorage.clear();
        const km = new SimpleKeyManager();
        await km.initialize();
        setKeyManager(km);
      }
    };
    initKeyManager();
  }, []);

  const handleRegister = async () => {
    if (!keyManager || !userId || !username) {
      alert('Please fill in all fields');
      return;
    }

    try {
      if (!keyManager.identityKeyPair || !keyManager.identityKeyPair.publicKey) {
        await keyManager.initialize();
      }
      
      const keys = keyManager.getKeysForUpload();
      
      if (!keys || !keys.identityPublicKey) {
        throw new Error('Failed to generate keys. Please try again.');
      }
      
      await axios.post(`${API_URL}/keys/register`, {
        userId,
        username,
        identityPublicKey: keys.identityPublicKey
      });

      setIsRegistered(true);
      keyManager.saveSessions();

      const ws = io(WS_URL);
      ws.on('connect', () => {
        ws.emit('register', userId);
        console.log('Connected to server');
      });

      ws.on('encrypted-message', async (data) => {
        const { senderId, messagePacket } = data;
        
        if (senderId === userId) {
          console.warn('Ignoring message from ourselves:', senderId);
          return;
        }
        
        console.log('RECEIVED MESSAGE:', {
          senderId,
          myUserId: userId,
          ciphertext: messagePacket?.ciphertext,
          iv: messagePacket?.iv
        });
        
        if (!senderId || !messagePacket) {
          console.error('Invalid encrypted message data:', data);
          return;
        }
        
        let session = null;
        try {
          const isFirstMessage = messagePacket?.messageNumber === 0;
          
          if (isFirstMessage) {
            console.error('First message received - recreating session');
            if (keyManager.sessions.has(senderId)) {
              keyManager.removeSession(senderId);
            } else {
              keyManager.removeSession(senderId);
            }
          }
          
          session = keyManager.getSession(senderId);
          if (!session || isFirstMessage) {
            try {
              const response = await axios.get(`${API_URL}/keys/prekey-bundle/${senderId}`);
              if (!response.data || !response.data.identityKey) {
                console.error(`Invalid pre-key bundle for ${senderId}`);
                return;
              }
              console.error(`Creating session for senderId: ${senderId}`);
              session = await keyManager.getOrCreateSession(senderId, response.data.identityKey);
              keyManager.saveSessions();
              console.error(`Session created for senderId: ${senderId}`);
            } catch (error) {
              console.error(`Failed to get pre-key bundle for ${senderId}:`, error);
              return;
            }
          }

          if (!session || !session.isInitialized) {
            console.error(`Session not initialized for ${senderId}`);
            return;
          }

          console.log('Attempting to decrypt message:', {
            senderId,
            ciphertext: messagePacket.ciphertext,
            iv: messagePacket.iv
          });
          
          const plaintext = await session.decryptMessage(messagePacket);
          
          console.log('Successfully decrypted message from', senderId);
          setMessages(prev => [...prev, {
            from: senderId,
            text: plaintext,
            timestamp: new Date().toLocaleTimeString()
          }]);
        } catch (error) {
          console.error('Decryption error:', error);
          
          if (session && session.isInitialized) {
            console.warn('Session exists but decryption failed. Attempting to recreate session...');
            try {
              keyManager.sessions.delete(senderId);
              const preKeyResponse = await axios.get(`${API_URL}/keys/prekey-bundle/${senderId}`);
              if (preKeyResponse.data && preKeyResponse.data.identityKey) {
                const newSession = await keyManager.getOrCreateSession(senderId, preKeyResponse.data.identityKey);
                keyManager.saveSessions();
                console.log('Recreated session. Retrying decryption...');
                const plaintext = await newSession.decryptMessage(messagePacket);
                setMessages(prev => [...prev, {
                  from: senderId,
                  text: plaintext,
                  timestamp: new Date().toLocaleTimeString()
                }]);
                console.log('Successfully decrypted message after recreating session');
              }
            } catch (retryError) {
              console.error('Failed to recreate session and retry decryption:', retryError);
            }
          }
        }
      });

      ws.on('delivery-ack', (data) => {
        const { messageId } = data;
        console.log('Message delivered:', messageId);
      });

      const fetchOfflineMessages = async () => {
        if (!userId) {
          console.log('Skipping offline messages fetch: userId not set');
          return;
        }
        
        try {
          const response = await axios.get(`${API_URL}/messaging/offline-messages/${userId}`);
          const offlineMessages = response.data.messages || [];
          
          for (const msgData of offlineMessages) {
            let senderId, messagePacket;
            
            if (msgData.senderId && msgData.messagePacket) {
              senderId = msgData.senderId;
              messagePacket = msgData.messagePacket;
            } else if (msgData.ciphertext || msgData.dhPublicKey) {
              console.warn('Offline message missing senderId, cannot decrypt');
              continue;
            } else {
              console.warn('Skipping invalid offline message format:', msgData);
              continue;
            }
            
            if (!senderId || !messagePacket) {
              console.warn('Skipping invalid offline message:', msgData);
              continue;
            }
            
            let session = keyManager.getSession(senderId);
            if (!session) {
              try {
                const preKeyResponse = await axios.get(`${API_URL}/keys/prekey-bundle/${senderId}`);
                if (!preKeyResponse.data || !preKeyResponse.data.identityKey) {
                  console.warn(`Cannot create session for ${senderId}: invalid pre-key bundle`);
                  continue;
                }
                session = await keyManager.getOrCreateSession(senderId, preKeyResponse.data.identityKey);
                keyManager.saveSessions();
              } catch (error) {
                console.error(`Failed to get pre-key bundle for ${senderId}:`, error);
                continue;
              }
            }

            if (!session || !session.isInitialized) {
              console.warn(`Session not initialized for ${senderId}, skipping offline message`);
              continue;
            }

            try {
              console.log('Processing OFFLINE message:', {
                senderId,
                ciphertext: messagePacket.ciphertext,
                iv: messagePacket.iv
              });
              const plaintext = await session.decryptMessage(messagePacket);
              setMessages(prev => [...prev, {
                from: senderId,
                text: plaintext,
                timestamp: new Date().toLocaleTimeString(),
                isOffline: true
              }]);
              console.log('Successfully decrypted offline message from', senderId);
            } catch (error) {
              console.error('Failed to decrypt offline message:', error);
              
              if (session && session.isInitialized) {
                console.warn('Session exists but decryption failed. Attempting to recreate session...');
                try {
                  keyManager.sessions.delete(senderId);
                  const preKeyResponse = await axios.get(`${API_URL}/keys/prekey-bundle/${senderId}`);
                  if (preKeyResponse.data && preKeyResponse.data.identityKey) {
                    const newSession = await keyManager.getOrCreateSession(senderId, preKeyResponse.data.identityKey);
                    keyManager.saveSessions();
                    console.log('Recreated session. Retrying decryption...');
                    const plaintext = await newSession.decryptMessage(messagePacket);
                    setMessages(prev => [...prev, {
                      from: senderId,
                      text: plaintext,
                      timestamp: new Date().toLocaleTimeString(),
                      isOffline: true
                    }]);
                    console.log('Successfully decrypted offline message after recreating session');
                  }
                } catch (retryError) {
                  console.error('Failed to recreate session and retry decryption:', retryError);
                }
              }
            }
          }
        } catch (error) {
          if (error.response && error.response.status !== 404) {
            console.error('Failed to fetch offline messages:', error);
          }
        }
      };

      setTimeout(() => {
        fetchOfflineMessages();
      }, 500);

      setSocket(ws);
    } catch (error) {
      console.error('Registration error:', error);
      const errorMessage = error.response?.data?.error || error.message || 'Unknown error';
      alert('Registration failed: ' + errorMessage);
    }
  };

  const handleSendMessage = async () => {
    if (!message || !recipientId || !keyManager || !socket) {
      alert('Please fill in message and recipient ID');
      return;
    }

    try {
      let session = keyManager.getSession(recipientId);
      if (!session || !session.isInitialized) {
        try {
          console.log(`Fetching pre-key bundle for ${recipientId}...`);
          const response = await axios.get(`${API_URL}/keys/prekey-bundle/${recipientId}`);
          
          if (!response.data || !response.data.identityKey) {
            throw new Error(`User ${recipientId} not found. Please make sure they are registered.`);
          }
          
          console.log('Identity key received');
          
          if (!keyManager.identityKeyPair || !keyManager.identityKeyPair.publicKey) {
            throw new Error('Your keys are not initialized. Please refresh the page and register again.');
          }
          
          console.error(`Creating session for recipientId: ${recipientId}`);
          session = await keyManager.getOrCreateSession(recipientId, response.data.identityKey);
          
          if (!session || !session.isInitialized) {
            console.error('Session initialization failed');
            throw new Error('Failed to initialize session. Please check that both users are properly registered and try again.');
          }
          
          console.log(`Session created for recipientId: ${recipientId}`);
          keyManager.saveSessions();
        } catch (error) {
          console.error('Error creating session:', error);
          if (error.response && error.response.status === 404) {
            throw new Error(`User ${recipientId} is not registered. Please ask them to register first.`);
          }
          throw error;
        }
      }

      if (!session || !session.isInitialized) {
        throw new Error('Session not initialized. Please try sending the message again.');
      }
      
      const messagePacket = await session.encryptMessage(message);

      console.log('SENDING MESSAGE PACKET:', {
        recipientId,
        ciphertext: messagePacket.ciphertext,
        iv: messagePacket.iv
      });

      const messageId = Date.now().toString();
      
      socket.emit('encrypted-message', {
        recipientId,
        messagePacket,
        messageId
      });

      axios.post(`${API_URL}/messaging/offline-message`, {
        recipientId,
        messagePacket,
        senderId: userId
      }).catch(error => {
        console.log('Offline message storage failed:', error.message);
      });

      setMessages(prev => [...prev, {
        from: 'me',
        to: recipientId,
        text: message,
        timestamp: new Date().toLocaleTimeString()
      }]);

      setMessage('');
    } catch (error) {
      console.error('Send message error:', error);
      alert('Failed to send message: ' + error.message);
    }
  };

  if (!isRegistered) {
    return (
      <div className="App">
        <div className="container">
          <h1>E2E Encrypted Messaging</h1>
          <div className="register-form">
            <input
              type="text"
              placeholder="User ID"
              value={userId}
              onChange={(e) => setUserId(e.target.value)}
            />
            <input
              type="text"
              placeholder="Username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
            <button onClick={handleRegister}>Register</button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="App">
      <div className="container">
        <h1>E2E Encrypted Messaging</h1>
        <div className="user-info">
          <p>Logged in as: <strong>{username}</strong> ({userId})</p>
        </div>
        
        <div className="tabs">
          <button 
            className={activeTab === 'direct' ? 'active' : ''}
            onClick={() => setActiveTab('direct')}
          >
            Direct Messages
          </button>
          <button 
            className={activeTab === 'group' ? 'active' : ''}
            onClick={() => setActiveTab('group')}
          >
            Group Chat
          </button>
        </div>

        {activeTab === 'direct' ? (
          <div className="chat-container">
            <div className="messages">
              {messages.map((msg, idx) => (
                <div key={idx} className={`message ${msg.from === 'me' ? 'sent' : 'received'}`}>
                  <div className="message-header">
                    <span>{msg.from === 'me' ? 'You' : msg.from}</span>
                    <span className="timestamp">
                      {msg.timestamp} {msg.isOffline && '(offline)'}
                    </span>
                  </div>
                  <div className="message-text">{msg.text}</div>
                </div>
              ))}
            </div>
            
            <div className="input-area">
              <input
                type="text"
                placeholder="Recipient User ID"
                value={recipientId}
                onChange={(e) => setRecipientId(e.target.value)}
                className="recipient-input"
              />
              <input
                type="text"
                placeholder="Type your message..."
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                onKeyPress={(e) => e.key === 'Enter' && handleSendMessage()}
                className="message-input"
              />
              <button onClick={handleSendMessage}>Send</button>
            </div>
          </div>
        ) : (
          <GroupChat userId={userId} socket={socket} keyManager={keyManager} />
        )}
      </div>
    </div>
  );
}

export default App;
