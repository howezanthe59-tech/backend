const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
require('dotenv').config();

const authRoutes    = require('./routes/auth');
const productRoutes = require('./routes/products');
const orderRoutes   = require('./routes/orders');
const userRoutes    = require('./routes/users');

const app = express();

// Security middleware
app.use(helmet({
  crossOriginResourcePolicy: false
}));

// CORS — allow Angular dev server and any Netlify URL
app.use(cors({
  origin: [
    'http://localhost:4200',
    'http://localhost:4201',
    'https://localhost:4200',
    /\.netlify\.app$/
  ],
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(morgan('dev'));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Routes
app.use('/api/auth',     authRoutes);
app.use('/api/products', productRoutes);
app.use('/api/orders',   orderRoutes);
app.use('/api/users',    userRoutes);

// Health check — test this in browser: http://localhost:3000/api/health
app.get('/api/health', (req, res) => {
  res.json({ status: 'OK', message: 'Jamaican Heritage API running' });
});

// Test products endpoint directly
app.get('/api/test', async (req, res) => {
  const db = require('./config/db');
  try {
    const [rows] = await db.execute('SELECT COUNT(*) as count FROM products');
    res.json({ products_in_db: rows[0].count });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 404
app.use((req, res) => {
  res.status(404).json({ message: `Route ${req.method} ${req.path} not found` });
});

// Error handler
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ message: 'Internal server error' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`🇯🇲 Jamaican Heritage API running on http://localhost:${PORT}`);
  console.log(`📦 Test products: http://localhost:${PORT}/api/products`);
});
// ```

// ---

// ## Step 4 — Test the backend before opening Angular

// After restarting the backend (`npm run dev`), open your browser and go to:
// ```
// http://localhost:3000/api/products
// ```

// You should see a JSON array of 9 products. If you see an error, paste it here.

// Then go to:
// ```
// http://localhost:3000/api/test