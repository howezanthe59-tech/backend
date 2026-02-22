const express = require('express');
const router = express.Router();
const { verifyToken } = require('../middleware/auth.middleware');
const db = require('../config/db');

// GET profile (protected)
router.get('/profile', verifyToken, async (req, res) => {
  try {
    const [users] = await db.execute(
      'SELECT id, full_name, email, created_at FROM users WHERE id = ?',
      [req.user.id]
    );
    if (users.length === 0) return res.status(404).json({ message: 'User not found' });
    res.json(users[0]);
  } catch (error) {
    res.status(500).json({ message: 'Error fetching profile' });
  }
});

// UPDATE profile (protected)
router.put('/profile', verifyToken, async (req, res) => {
  const { full_name } = req.body;
  try {
    await db.execute('UPDATE users SET full_name = ? WHERE id = ?', [full_name, req.user.id]);
    res.json({ message: 'Profile updated successfully!' });
  } catch (error) {
    res.status(500).json({ message: 'Error updating profile' });
  }
});

module.exports = router;