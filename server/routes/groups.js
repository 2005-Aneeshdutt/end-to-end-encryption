const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const {
  createGroup,
  getGroup,
  addGroupMember,
  removeGroupMember
} = require('../database/db');

// Create group
router.post('/create', (req, res) => {
  try {
    const { creatorId, memberIds } = req.body;

    if (!creatorId || !memberIds || !Array.isArray(memberIds)) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const groupId = uuidv4();
    const allMembers = [creatorId, ...memberIds];
    const group = createGroup(groupId, creatorId, allMembers);

    res.json({
      success: true,
      groupId: group.groupId,
      members: Array.from(group.members)
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Add member to group
router.post('/:groupId/add-member', (req, res) => {
  try {
    const { groupId } = req.params;
    const { userId } = req.body;

    if (!userId) {
      return res.status(400).json({ error: 'Missing userId' });
    }

    addGroupMember(groupId, userId);
    const group = getGroup(groupId);

    res.json({
      success: true,
      members: Array.from(group.members)
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Remove member from group
router.post('/:groupId/remove-member', (req, res) => {
  try {
    const { groupId } = req.params;
    const { userId } = req.body;

    if (!userId) {
      return res.status(400).json({ error: 'Missing userId' });
    }

    removeGroupMember(groupId, userId);
    const group = getGroup(groupId);

    res.json({
      success: true,
      members: Array.from(group.members)
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Get group info
router.get('/:groupId', (req, res) => {
  try {
    const { groupId } = req.params;
    const group = getGroup(groupId);

    if (!group) {
      return res.status(404).json({ error: 'Group not found' });
    }

    res.json({
      groupId: group.groupId,
      creatorId: group.creatorId,
      members: Array.from(group.members)
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

module.exports = router;
