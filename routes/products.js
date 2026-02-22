const express = require('express');
const router = express.Router();
const db = require('../config/db');

// GET all products (with optional category filter)
router.get('/', async (req, res) => {
  try {
    const { category } = req.query;
    let query = 'SELECT * FROM products';
    let params = [];

    if (category && category !== 'all') {
      query += ' WHERE category = ?';
      params.push(category);
    }

    query += ' ORDER BY id ASC';

    const [products] = await db.execute(query, params);

    // Ensure all fields are correct types
    const cleaned = products.map(p => ({
      id: p.id,
      name: p.name || '',
      price: parseFloat(p.price) || 0,
      description: p.description || '',
      image: p.image || '',
      category: p.category || '',
      stock: parseInt(p.stock) || 0,
      badge: p.badge || null
    }));

    res.json(cleaned);
  } catch (error) {
    console.error('Products GET error:', error);
    res.status(500).json({ message: 'Error fetching products', error: error.message });
  }
});

// GET single product by ID
router.get('/:id', async (req, res) => {
  try {
    const [products] = await db.execute(
      'SELECT * FROM products WHERE id = ?',
      [req.params.id]
    );

    if (products.length === 0) {
      return res.status(404).json({ message: 'Product not found' });
    }

    const p = products[0];
    res.json({
      id: p.id,
      name: p.name || '',
      price: parseFloat(p.price) || 0,
      description: p.description || '',
      image: p.image || '',
      category: p.category || '',
      stock: parseInt(p.stock) || 0,
      badge: p.badge || null
    });
  } catch (error) {
    console.error('Product GET by ID error:', error);
    res.status(500).json({ message: 'Error fetching product', error: error.message });
  }
});

module.exports = router;