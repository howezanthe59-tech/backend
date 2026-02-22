const express = require('express');
const router = express.Router();
const { verifyToken } = require('../middleware/auth.middleware');
const db = require('../config/db');

// GET user orders (protected)
router.get('/', verifyToken, async (req, res) => {
  try {
    const [orders] = await db.execute(
      `SELECT o.*, GROUP_CONCAT(p.name) as product_names 
       FROM orders o 
       LEFT JOIN order_items oi ON o.id = oi.order_id 
       LEFT JOIN products p ON oi.product_id = p.id 
       WHERE o.user_id = ? 
       GROUP BY o.id 
       ORDER BY o.created_at DESC`,
      [req.user.id]
    );
    res.json(orders);
  } catch (error) {
    res.status(500).json({ message: 'Error fetching orders' });
  }
});

// CREATE order (protected)
router.post('/', verifyToken, async (req, res) => {
  const { items, total_amount } = req.body;
  const conn = await db.getConnection();
  try {
    await conn.beginTransaction();

    const [orderResult] = await conn.execute(
      'INSERT INTO orders (user_id, total_amount) VALUES (?, ?)',
      [req.user.id, total_amount]
    );

    const orderId = orderResult.insertId;
    for (const item of items) {
      await conn.execute(
        'INSERT INTO order_items (order_id, product_id, quantity, price) VALUES (?, ?, ?, ?)',
        [orderId, item.product_id, item.quantity, item.price]
      );
    }

    await conn.commit();
    res.status(201).json({ message: 'Order placed successfully!', orderId });
  } catch (error) {
    await conn.rollback();
    res.status(500).json({ message: 'Error creating order' });
  } finally {
    conn.release();
  }
});

module.exports = router;