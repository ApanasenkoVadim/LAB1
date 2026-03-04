const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');

const app = express();
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET || 'change-me-in-production';
const PORT = process.env.PORT || 3000;


let userIdCounter = 1;
const usersByUsername = new Map();
const usersById = new Map();
const userSessionToken = new Map();
const passwordResetTokens = new Map(); 
const loginLog = [];

function escapeOutput(str) {
  if (typeof str !== 'string') return str;
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function logLoginAttempt(username, ip, success, reason = '') {
  const entry = {
    time: new Date().toISOString(),
    username: escapeOutput(username),
    ip: ip || '',
    success,
    reason,
  };
  loginLog.push(entry);
  console.log(`[LOGIN] ${entry.time} ${entry.username} ${entry.ip} success=${success} ${reason}`);
}

const loginRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 3,
  message: { error: 'Too many login attempts. Try again in a minute.' },
  standardHeaders: true,
});

function authenticate(req, res, next) {
  const authHeader = req.headers.authorization;
  const token = authHeader?.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) {
    return res.status(401).json({ error: 'Token required' });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const user = usersById.get(payload.userId);
    if (!user) return res.status(401).json({ error: 'User not found' });
    const currentSessionId = userSessionToken.get(user.id);
    if (currentSessionId !== payload.sessionTokenId) {
      return res.status(401).json({ error: 'Session invalid or expired (another session active)' });
    }
    req.user = user;
    req.payload = payload;
    next();
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      return res.status(401).json({ error: 'Token expired' });
    }
    return res.status(401).json({ error: 'Invalid token' });
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ error: 'Unauthorized' });
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    next();
  };
}

app.post('/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }
  const safeUsername = String(username).trim().slice(0, 100);
  if (usersByUsername.has(safeUsername)) {
    return res.status(409).json({ error: 'Username already taken' });
  }
  const passwordHash = await bcrypt.hash(password, 10);
  const user = {
    id: userIdCounter++,
    username: safeUsername,
    passwordHash,
    role: 'user',
    lastLogin: null,
  };
  usersByUsername.set(user.username, user);
  usersById.set(user.id, user);
  res.status(201).json({
    id: user.id,
    username: escapeOutput(user.username),
    role: user.role,
  });
});

app.post('/login', loginRateLimiter, async (req, res) => {
  const { username, password } = req.body;
  const ip = req.ip || req.socket?.remoteAddress;
  if (!username || !password) {
    logLoginAttempt(username || '', ip, false, 'missing credentials');
    return res.status(400).json({ error: 'Username and password required' });
  }
  const user = usersByUsername.get(String(username).trim());
  if (!user) {
    logLoginAttempt(username, ip, false, 'user not found');
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  const match = await bcrypt.compare(password, user.passwordHash);
  if (!match) {
    logLoginAttempt(username, ip, false, 'wrong password');
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  user.lastLogin = new Date();
  const sessionTokenId = crypto.randomUUID();
  userSessionToken.set(user.id, sessionTokenId);
  const token = jwt.sign(
    { userId: user.id, role: user.role, sessionTokenId },
    JWT_SECRET,
    { expiresIn: '15m' }
  );
  logLoginAttempt(username, ip, true);
  res.json({
    token,
    expiresIn: '15m',
    user: { id: user.id, username: escapeOutput(user.username), role: user.role },
  });
});

app.post('/refresh', authenticate, (req, res) => {
  const sessionTokenId = crypto.randomUUID();
  userSessionToken.set(req.user.id, sessionTokenId);
  const token = jwt.sign(
    { userId: req.user.id, role: req.user.role, sessionTokenId },
    JWT_SECRET,
    { expiresIn: '15m' }
  );
  res.json({ token, expiresIn: '15m' });
});

app.post('/logout', authenticate, (req, res) => {
  userSessionToken.delete(req.user.id);
  res.json({ message: 'Logged out' });
});

app.get('/profile', authenticate, (req, res) => {
  res.json({
    id: req.user.id,
    username: escapeOutput(req.user.username),
    role: req.user.role,
    lastLogin: req.user.lastLogin,
  });
});

app.get('/admin', authenticate, requireRole('admin'), (req, res) => {
  res.json({ message: 'Admin panel' });
});

app.patch('/admin/users/:id/role', authenticate, requireRole('admin'), (req, res) => {
  const role = req.body.role;
  if (!['user', 'moderator', 'admin'].includes(role)) {
    return res.status(400).json({ error: 'Invalid role' });
  }
  const user = usersById.get(Number(req.params.id));
  if (!user) return res.status(404).json({ error: 'User not found' });
  user.role = role;
  res.json({ id: user.id, username: escapeOutput(user.username), role: user.role });
});

app.get('/moderator', authenticate, requireRole('moderator', 'admin'), (req, res) => {
  res.json({ message: 'Moderator panel' });
});

app.post('/forgot-password', (req, res) => {
  const { username } = req.body;
  const user = username ? usersByUsername.get(String(username).trim()) : null;
  if (!user) {
    return res.json({ message: 'If the user exists, a reset link would be sent.' });
  }
  const token = crypto.randomBytes(32).toString('hex');
  passwordResetTokens.set(token, {
    userId: user.id,
    expiresAt: Date.now() + 60 * 60 * 1000,
  });
  console.log(`[PASSWORD RESET] Token for ${user.username} (valid 1h): ${token}`);
  res.json({ message: 'If the user exists, a reset link would be sent.', resetToken: token });
});

app.post('/reset-password', (req, res) => {
  const { token, newPassword } = req.body;
  if (!token || !newPassword) {
    return res.status(400).json({ error: 'Token and newPassword required' });
  }
  const data = passwordResetTokens.get(token);
  if (!data) {
    return res.status(400).json({ error: 'Invalid or expired token' });
  }
  passwordResetTokens.delete(token);
  if (Date.now() > data.expiresAt) {
    return res.status(400).json({ error: 'Token expired' });
  }
  const user = usersById.get(data.userId);
  if (!user) return res.status(400).json({ error: 'User not found' });
  bcrypt.hash(newPassword, 10).then((passwordHash) => {
    user.passwordHash = passwordHash;
    res.json({ message: 'Password reset successful' });
  });
});

app.get('/admin/login-log', authenticate, requireRole('admin'), (req, res) => {
  res.json({ log: loginLog.slice(-100) });
});

async function ensureAdmin() {
  if (usersByUsername.has('admin')) return;
  const passwordHash = await bcrypt.hash('admin123', 10);
  const user = {
    id: userIdCounter++,
    username: 'admin',
    passwordHash,
    role: 'admin',
    lastLogin: null,
  };
  usersByUsername.set(user.username, user);
  usersById.set(user.id, user);
  console.log('Created default admin (admin / admin123)');
}

ensureAdmin().then(() => {
  app.listen(PORT, () => {
    console.log(`Auth service running on http://localhost:${PORT}`);
  });
});
