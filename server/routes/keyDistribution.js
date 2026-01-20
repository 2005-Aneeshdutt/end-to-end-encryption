const express = require('express');
const router = express.Router();
const {
  createUser,
  getUser,
  storeIdentityKey,
  getIdentityKey,
  storeSignedPreKey,
  getSignedPreKey,
  addOneTimePreKey,
  getOneTimePreKey
} = require('../database/db');

router.post('/register', (req, res) => {
  try {
    const { userId, username, identityPublicKey } = req.body;

    if (!userId || !username || !identityPublicKey) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const user = createUser(userId, username);
    storeIdentityKey(userId, identityPublicKey);

    res.json({
      success: true,
      userId: user.userId,
      username: user.username
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

router.post('/upload-signed-prekey', (req, res) => {
  try {
    const { userId, signedPreKey } = req.body;

    if (!userId || !signedPreKey) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    storeSignedPreKey(userId, signedPreKey);
    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

router.post('/upload-one-time-prekeys', (req, res) => {
  try {
    const { userId, preKeys } = req.body;

    if (!userId || !preKeys || !Array.isArray(preKeys)) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    preKeys.forEach(preKey => {
      addOneTimePreKey(userId, preKey);
    });

    res.json({ 
      success: true, 
      count: preKeys.length 
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

router.get('/prekey-bundle/:userId', (req, res) => {
  try {
    const { userId } = req.params;

    const identityKey = getIdentityKey(userId);

    if (!identityKey) {
      return res.status(404).json({ error: 'User not found' });
    }

    const preKeyBundle = {
      identityKey
    };

    res.json(preKeyBundle);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

router.get('/user/:userId', (req, res) => {
  try {
    const { userId } = req.params;
    const user = getUser(userId);

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.json({
      userId: user.userId,
      username: user.username
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

module.exports = router;
