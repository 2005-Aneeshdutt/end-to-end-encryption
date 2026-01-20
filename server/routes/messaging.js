const express = require('express');
const router = express.Router();
const {
  storeOfflineMessage,
  getOfflineMessages
} = require('../database/db');

router.post('/offline-message', (req, res) => {
  try {
    const { recipientId, messagePacket, senderId } = req.body;

    if (!recipientId || !messagePacket) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    storeOfflineMessage(recipientId, messagePacket, senderId);
    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

router.get('/offline-messages/:userId', (req, res) => {
  try {
    const { userId } = req.params;
    const messages = getOfflineMessages(userId);
    res.json({ messages });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

module.exports = router;
