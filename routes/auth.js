const express    = require('express');
const router     = express.Router();
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const crypto     = require('crypto');          // built-in Node — no install needed
const nodemailer = require('nodemailer');
const { body, validationResult } = require('express-validator');
const db         = require('../config/db');

// ================================================================
// HELPERS
// ================================================================

/** Hash a raw token with SHA-256 so we never store the plain value */
function hashToken(raw) {
  return crypto.createHash('sha256').update(raw).digest('hex');
}

/** Build a nodemailer transporter from .env variables */
function getTransporter() {
  return nodemailer.createTransport({
    service: process.env.EMAIL_SERVICE || 'gmail',   // 'gmail' | 'outlook' | etc.
    auth: {
      user: process.env.EMAIL_USER,
      pass: process.env.EMAIL_PASS                   // Gmail App Password (not your login password)
    }
  });
}

// ================================================================
// REGISTER
// ================================================================
router.post('/register', [
  body('full_name').trim().notEmpty().withMessage('Full name is required'),
  body('email').isEmail().normalizeEmail().withMessage('Valid email required'),
  body('password')
    .isLength({ min: 8 }).withMessage('Password must be at least 8 characters')
    .matches(/[A-Z]/).withMessage('Password must contain an uppercase letter')
    .matches(/[0-9]/).withMessage('Password must contain a number')
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

  const { full_name, email, password } = req.body;

  try {
    const [existing] = await db.execute('SELECT id FROM users WHERE email = ?', [email]);
    if (existing.length > 0) {
      return res.status(409).json({ message: 'Email already registered.' });
    }

    const hashedPassword = await bcrypt.hash(password, 12);
    const [result] = await db.execute(
      'INSERT INTO users (full_name, email, password) VALUES (?, ?, ?)',
      [full_name, email, hashedPassword]
    );

    const token = jwt.sign(
      { id: result.insertId, email, full_name },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN }
    );

    res.status(201).json({
      message: 'Account created successfully!',
      token,
      user: { id: result.insertId, full_name, email }
    });
  } catch (error) {
    console.error('Register error:', error);
    res.status(500).json({ message: 'Server error during registration.' });
  }
});

// ================================================================
// LOGIN
// ================================================================
router.post('/login', [
  body('email').isEmail().normalizeEmail(),
  body('password').notEmpty()
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

  const { email, password } = req.body;

  try {
    const [users] = await db.execute('SELECT * FROM users WHERE email = ?', [email]);
    if (users.length === 0) {
      return res.status(401).json({ message: 'Invalid email or password.' });
    }

    const user = users[0];
    const passwordMatch = await bcrypt.compare(password, user.password);
    if (!passwordMatch) {
      return res.status(401).json({ message: 'Invalid email or password.' });
    }

    const token = jwt.sign(
      { id: user.id, email: user.email, full_name: user.full_name },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN }
    );

    res.json({
      message: 'Login successful!',
      token,
      user: { id: user.id, full_name: user.full_name, email: user.email }
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ message: 'Server error during login.' });
  }
});

// ================================================================
// FORGOT PASSWORD  —  POST /api/auth/forgot-password
//
// Flow:
//  1. User submits their email
//  2. We generate a cryptographically-secure random token
//  3. We hash it and store the hash + expiry in DB
//  4. We email the user a link containing the RAW token
//  5. We always return 200 (don't reveal if email exists)
// ================================================================
router.post('/forgot-password', [
  body('email').isEmail().normalizeEmail().withMessage('Valid email required')
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

  const { email } = req.body;

  // Always respond with 200 so attackers can't enumerate accounts
  const safeResponse = { message: 'If that email is registered, a reset link has been sent.' };

  try {
    const [users] = await db.execute(
      'SELECT id, full_name FROM users WHERE email = ?',
      [email]
    );

    // If no user found — still return 200 (security best practice)
    if (users.length === 0) {
      return res.json(safeResponse);
    }

    const user = users[0];

    // Delete any existing unused tokens for this user
    await db.execute(
      'DELETE FROM password_reset_tokens WHERE user_id = ? AND used = 0',
      [user.id]
    );

    // Generate a 32-byte (64 hex chars) cryptographically secure token
    const rawToken = crypto.randomBytes(32).toString('hex');
    const hashedToken = hashToken(rawToken);

    // Expires in 1 hour
    const expiresAt = new Date(Date.now() + 60 * 60 * 1000);

    // Store hashed token in DB
    await db.execute(
      'INSERT INTO password_reset_tokens (user_id, token, expires_at) VALUES (?, ?, ?)',
      [user.id, hashedToken, expiresAt]
    );

    // Build reset URL — frontend will handle this route
    const resetUrl = `${process.env.FRONTEND_URL}/auth/reset-password?token=${rawToken}&email=${encodeURIComponent(email)}`;

    // Send email
    const transporter = getTransporter();
    await transporter.sendMail({
      from: `"TrooperGear Jamaica" <${process.env.EMAIL_USER}>`,
      to: email,
      subject: '🔐 Reset Your TrooperGear Password',
      html: `
        <!DOCTYPE html>
        <html>
        <head>
          <meta charset="utf-8">
          <style>
            body { font-family: Arial, sans-serif; background: #0a0a0a; color: #e5e7eb; margin: 0; padding: 0; }
            .wrapper { max-width: 600px; margin: 40px auto; background: #111; border-radius: 16px; overflow: hidden; border: 1px solid #222; }
            .header { background: #FFD700; padding: 32px; text-align: center; }
            .header h1 { color: #000; margin: 0; font-size: 24px; }
            .body { padding: 40px 32px; }
            .body p { color: #aaa; line-height: 1.7; margin-bottom: 16px; }
            .body strong { color: #fff; }
            .btn { display: inline-block; background: #FFD700; color: #000 !important; padding: 14px 32px; border-radius: 50px; font-weight: 700; font-size: 16px; text-decoration: none; margin: 24px 0; }
            .footer { padding: 24px 32px; border-top: 1px solid #222; }
            .footer p { color: #444; font-size: 13px; line-height: 1.6; }
            .url-box { background: #1a1a1a; border: 1px solid #333; border-radius: 8px; padding: 12px 16px; font-family: monospace; font-size: 12px; color: #666; word-break: break-all; margin-top: 16px; }
          </style>
        </head>
        <body>
          <div class="wrapper">
            <div class="header">
              <h1>🇯🇲 TrooperGear Jamaica</h1>
            </div>
            <div class="body">
              <p>Hi <strong>${user.full_name}</strong>,</p>
              <p>We received a request to reset the password for your TrooperGear account.</p>
              <p>Click the button below to set a new password. This link is valid for <strong>1 hour</strong>.</p>
              <div style="text-align:center;">
                <a href="${resetUrl}" class="btn">Reset My Password</a>
              </div>
              <p>If the button doesn't work, copy and paste this link into your browser:</p>
              <div class="url-box">${resetUrl}</div>
            </div>
            <div class="footer">
              <p>If you didn't request a password reset, you can safely ignore this email. Your password will not change.</p>
              <p>For security, this link expires in 1 hour and can only be used once.</p>
              <p style="color:#333;">— The TrooperGear Team</p>
            </div>
          </div>
        </body>
        </html>
      `
    });

    console.log(`✅ Password reset email sent to ${email}`);
    res.json(safeResponse);

  } catch (error) {
    console.error('Forgot password error:', error);
    // Still return 200 to not reveal info, but log the real error
    res.json(safeResponse);
  }
});

// ================================================================
// RESET PASSWORD  —  POST /api/auth/reset-password
//
// Flow:
//  1. Frontend sends { token, email, newPassword }
//  2. We hash the raw token and look it up in DB
//  3. Verify it's not expired and not already used
//  4. Hash the new password and update user record
//  5. Mark the token as used (one-time use)
// ================================================================
router.post('/reset-password', [
  body('token').notEmpty().withMessage('Reset token is required'),
  body('email').isEmail().normalizeEmail().withMessage('Valid email required'),
  body('newPassword')
    .isLength({ min: 8 }).withMessage('Password must be at least 8 characters')
    .matches(/[A-Z]/).withMessage('Password must contain an uppercase letter')
    .matches(/[0-9]/).withMessage('Password must contain a number')
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

  const { token, email, newPassword } = req.body;

  try {
    // Find user by email
    const [users] = await db.execute(
      'SELECT id FROM users WHERE email = ?',
      [email]
    );

    if (users.length === 0) {
      return res.status(400).json({ message: 'Invalid or expired reset link.' });
    }

    const userId = users[0].id;
    const hashedToken = hashToken(token);

    // Find valid token
    const [tokens] = await db.execute(
      `SELECT id, expires_at, used
       FROM password_reset_tokens
       WHERE token = ? AND user_id = ? AND used = 0`,
      [hashedToken, userId]
    );

    if (tokens.length === 0) {
      return res.status(400).json({ message: 'Invalid or expired reset link. Please request a new one.' });
    }

    const resetToken = tokens[0];

    // Check expiry
    if (new Date() > new Date(resetToken.expires_at)) {
      // Clean up expired token
      await db.execute('DELETE FROM password_reset_tokens WHERE id = ?', [resetToken.id]);
      return res.status(400).json({ message: 'This reset link has expired. Please request a new one.' });
    }

    // Hash the new password
    const hashedPassword = await bcrypt.hash(newPassword, 12);

    // Update user password
    await db.execute(
      'UPDATE users SET password = ? WHERE id = ?',
      [hashedPassword, userId]
    );

    // Mark token as used (don't delete — keeps audit trail)
    await db.execute(
      'UPDATE password_reset_tokens SET used = 1 WHERE id = ?',
      [resetToken.id]
    );

    console.log(`✅ Password reset successful for user_id=${userId}`);
    res.json({ message: 'Password reset successful! You can now log in with your new password.' });

  } catch (error) {
    console.error('Reset password error:', error);
    res.status(500).json({ message: 'Server error. Please try again.' });
  }
});

// ================================================================
// VERIFY RESET TOKEN  —  GET /api/auth/verify-reset-token
// Called by frontend when user lands on the reset page to validate
// the token before showing the form
// ================================================================
router.get('/verify-reset-token', async (req, res) => {
  const { token, email } = req.query;

  if (!token || !email) {
    return res.status(400).json({ valid: false, message: 'Missing token or email.' });
  }

  try {
    const [users] = await db.execute(
      'SELECT id FROM users WHERE email = ?',
      [decodeURIComponent(email)]
    );

    if (users.length === 0) {
      return res.json({ valid: false, message: 'Invalid reset link.' });
    }

    const userId = users[0].id;
    const hashedToken = hashToken(token);

    const [tokens] = await db.execute(
      `SELECT expires_at FROM password_reset_tokens
       WHERE token = ? AND user_id = ? AND used = 0`,
      [hashedToken, userId]
    );

    if (tokens.length === 0) {
      return res.json({ valid: false, message: 'Invalid or already used reset link.' });
    }

    if (new Date() > new Date(tokens[0].expires_at)) {
      return res.json({ valid: false, message: 'This reset link has expired.' });
    }

    res.json({ valid: true });

  } catch (error) {
    console.error('Verify token error:', error);
    res.json({ valid: false, message: 'Server error.' });
  }
});

module.exports = router;