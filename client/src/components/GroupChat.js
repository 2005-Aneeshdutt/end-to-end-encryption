import React, { useState, useEffect } from 'react';
import { GroupSession } from '../crypto/groupCrypto';
import axios from 'axios';
import io from 'socket.io-client';

const API_URL = 'http://localhost:5000/api';
const WS_URL = 'http://localhost:5000';

function GroupChat({ userId, socket, keyManager }) {
  const [groupId, setGroupId] = useState('');
  const [groupSession, setGroupSession] = useState(null);
  const [groupMessage, setGroupMessage] = useState('');
  const [groupMessages, setGroupMessages] = useState([]);
  const [memberIds, setMemberIds] = useState('');

  // Create group
  const handleCreateGroup = async () => {
    try {
      const members = memberIds.split(',').map(id => id.trim()).filter(id => id);
      const response = await axios.post(`${API_URL}/groups/create`, {
        creatorId: userId,
        memberIds: members
      });

      const newGroupId = response.data.groupId;
      const session = new GroupSession(newGroupId);
      session.initialize();
      
      // Add all members to session
      session.addMember(userId);
      members.forEach(memberId => {
        session.addMember(memberId);
      });

      setGroupSession(session);
      setGroupId(newGroupId);
      
      // Join group room
      socket.emit('join-group', newGroupId);
    } catch (error) {
      console.error('Create group error:', error);
      alert('Failed to create group: ' + error.message);
    }
  };

  // Join existing group
  const handleJoinGroup = async () => {
    try {
      const response = await axios.get(`${API_URL}/groups/${groupId}`);
      const session = new GroupSession(groupId);
      session.initialize();
      
      // Add all members
      response.data.members.forEach(memberId => {
        session.addMember(memberId);
      });

      // Rotate key (new member shouldn't read old messages)
      session.rotateGroupKey();

      setGroupSession(session);
      socket.emit('join-group', groupId);
    } catch (error) {
      console.error('Join group error:', error);
      alert('Failed to join group: ' + error.message);
    }
  };

  // Send group message
  const handleSendGroupMessage = async () => {
    if (!groupMessage || !groupSession || !socket) {
      return;
    }

    try {
      const messagePacket = await groupSession.encryptMessage(userId, groupMessage);
      
      socket.emit('group-encrypted-message', {
        groupId: groupSession.groupId,
        messagePacket
      });

      setGroupMessages(prev => [...prev, {
        from: userId,
        text: groupMessage,
        timestamp: new Date().toLocaleTimeString()
      }]);

      setGroupMessage('');
    } catch (error) {
      console.error('Send group message error:', error);
      alert('Failed to send message: ' + error.message);
    }
  };

  // Listen for group messages
  useEffect(() => {
    if (!socket) return;

    const handleGroupMessage = async (data) => {
      const { senderId, messagePacket } = data;
      
      if (!groupSession) return;

      try {
        const plaintext = await groupSession.decryptMessage(messagePacket);
        
        setGroupMessages(prev => [...prev, {
          from: senderId,
          text: plaintext,
          timestamp: new Date().toLocaleTimeString()
        }]);
      } catch (error) {
        console.error('Decrypt group message error:', error);
      }
    };

    socket.on('group-encrypted-message', handleGroupMessage);

    return () => {
      socket.off('group-encrypted-message', handleGroupMessage);
    };
  }, [socket, groupSession]);

  if (!groupSession) {
    return (
      <div className="group-chat-setup">
        <h3>Group Chat</h3>
        <div>
          <input
            type="text"
            placeholder="Member IDs (comma-separated)"
            value={memberIds}
            onChange={(e) => setMemberIds(e.target.value)}
          />
          <button onClick={handleCreateGroup}>Create Group</button>
        </div>
        <div>
          <input
            type="text"
            placeholder="Group ID"
            value={groupId}
            onChange={(e) => setGroupId(e.target.value)}
          />
          <button onClick={handleJoinGroup}>Join Group</button>
        </div>
      </div>
    );
  }

  return (
    <div className="group-chat">
      <h3>Group Chat: {groupId}</h3>
      <div className="group-messages">
        {groupMessages.map((msg, idx) => (
          <div key={idx} className={`message ${msg.from === userId ? 'sent' : 'received'}`}>
            <div className="message-header">
              <span>{msg.from === userId ? 'You' : msg.from}</span>
              <span className="timestamp">{msg.timestamp}</span>
            </div>
            <div className="message-text">{msg.text}</div>
          </div>
        ))}
      </div>
      <div className="input-area">
        <input
          type="text"
          placeholder="Type group message..."
          value={groupMessage}
          onChange={(e) => setGroupMessage(e.target.value)}
          onKeyPress={(e) => e.key === 'Enter' && handleSendGroupMessage()}
        />
        <button onClick={handleSendGroupMessage}>Send</button>
      </div>
    </div>
  );
}

export default GroupChat;
