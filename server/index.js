const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const cors = require('cors');
const keyDistributionRoutes = require('./routes/keyDistribution');
const messagingRoutes = require('./routes/messaging');
const groupRoutes = require('./routes/groups');
const { initializeDatabase } = require('./database/db');

const app = express();
const server = http.createServer(app);

const io = new Server(server, {
  cors: {
    origin: ["http://localhost:3000", "http://localhost:3001"],
    methods: ["GET", "POST"]
  }
});

app.use(cors({
  origin: ["http://localhost:3000", "http://localhost:3001"],
  credentials: true
}));
app.use(express.json());

initializeDatabase();

app.use('/api/keys', keyDistributionRoutes);
app.use('/api/messaging', messagingRoutes);
app.use('/api/groups', groupRoutes);

io.on('connection', (socket) => {
  console.log(`Client connected: ${socket.id}`);

  socket.on('register', (userId) => {
    socket.userId = userId;
    socket.join(`user:${userId}`);
    console.log(`User ${userId} registered on socket ${socket.id}`);
  });

  socket.on('encrypted-message', async (data) => {
    const { recipientId, messagePacket } = data;
    
    if (socket.userId === recipientId) {
      console.warn(`User ${socket.userId} attempted to send message to themselves. Ignoring.`);
      return;
    }
    
    if (!socket.userId) {
      console.error('Received encrypted-message from socket without userId. Socket not registered?');
      return;
    }
    
    console.log(`RELAY: ${socket.userId} -> ${recipientId}`, {
      ciphertext: messagePacket?.ciphertext,
      iv: messagePacket?.iv
    });
    
    const recipientRoom = `user:${recipientId}`;
    const socketsInRoom = await io.in(recipientRoom).fetchSockets();
    console.log(`Sending to room "${recipientRoom}": ${socketsInRoom.length} socket(s) in room`);
    
    io.to(recipientRoom).emit('encrypted-message', {
      senderId: socket.userId,
      messagePacket: messagePacket,
      timestamp: Date.now()
    });
    
    console.log(`Message relayed from ${socket.userId} to room ${recipientRoom}`);
  });

  socket.on('group-encrypted-message', async (data) => {
    const { groupId, messagePacket } = data;
    
    io.to(`group:${groupId}`).emit('group-encrypted-message', {
      senderId: socket.userId,
      groupId,
      messagePacket: messagePacket,
      timestamp: Date.now()
    });
  });

  socket.on('join-group', (groupId) => {
    socket.join(`group:${groupId}`);
    console.log(`User ${socket.userId} joined group ${groupId}`);
  });

  socket.on('leave-group', (groupId) => {
    socket.leave(`group:${groupId}`);
    console.log(`User ${socket.userId} left group ${groupId}`);
  });

  socket.on('delivery-ack', (data) => {
    const { messageId, recipientId } = data;
    io.to(`user:${recipientId}`).emit('delivery-ack', {
      messageId,
      timestamp: Date.now()
    });
  });

  socket.on('disconnect', () => {
    console.log(`Client disconnected: ${socket.id}`);
  });
});

const PORT = process.env.PORT || 5000;
server.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});

module.exports = { io };
