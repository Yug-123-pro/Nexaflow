const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { WebSocketServer } = require('ws');
const http = require('http');
require('dotenv').config();

const app = express();
app.use(express.json());
app.use(cors());

// ─── Connect to MongoDB ───────────────────────────────────────────────────────
mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log('✅ Connected to MongoDB'))
  .catch(err => console.error('❌ MongoDB connection error:', err));

const JWT_SECRET = process.env.JWT_SECRET || 'nexaflow_secret_key_change_this';

// ═══════════════════════════════════════════════════════════════════════════════
//  MODELS
// ═══════════════════════════════════════════════════════════════════════════════

const userSchema = new mongoose.Schema({
  name:      { type: String, required: true },
  email:     { type: String, required: true, unique: true, lowercase: true },
  password:  { type: String, required: true },
  bio:       { type: String, default: '' },
  gender:    { type: String, enum: ['male', 'female', 'other', 'prefer_not_to_say'], default: 'prefer_not_to_say' },
  role:      { type: String, enum: ['user', 'admin'], default: 'user' },
  createdAt: { type: Date, default: Date.now }
});
const User = mongoose.model('User', userSchema);

const messageSchema = new mongoose.Schema({
  userId:    { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
  name:      { type: String, required: true },
  email:     { type: String, required: true },
  message:   { type: String, required: true },
  notes:     { type: String, default: '' },
  status:    { type: String, enum: ['new', 'read', 'replied'], default: 'new' },
  createdAt: { type: Date, default: Date.now }
});
const Message = mongoose.model('Message', messageSchema);

// ═══════════════════════════════════════════════════════════════════════════════
//  AUTH MIDDLEWARE
// ═══════════════════════════════════════════════════════════════════════════════

function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer '))
    return res.status(401).json({ error: 'No token provided' });
  try {
    req.user = jwt.verify(authHeader.split(' ')[1], JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  AUTH ROUTES
// ═══════════════════════════════════════════════════════════════════════════════

app.post('/auth/register', async (req, res) => {
  try {
    const { name, email, password, bio, gender } = req.body;
    if (!name || !email || !password)
      return res.status(400).json({ error: 'Name, email and password are required' });
    if (password.length < 6)
      return res.status(400).json({ error: 'Password must be at least 6 characters' });
    const exists = await User.findOne({ email });
    if (exists) return res.status(409).json({ error: 'Email already registered' });
    const hashed = await bcrypt.hash(password, 10);
    const user = await User.create({ name, email, password: hashed, bio, gender });
    const token = jwt.sign({ id: user._id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
    res.status(201).json({ message: 'Account created', token, user: { id: user._id, name: user.name, email: user.email, bio: user.bio, gender: user.gender, role: user.role } });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
    const user = await User.findOne({ email });
    if (!user) return res.status(401).json({ error: 'Invalid email or password' });
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ error: 'Invalid email or password' });
    const token = jwt.sign({ id: user._id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ message: 'Login successful', token, user: { id: user._id, name: user.name, email: user.email, bio: user.bio, gender: user.gender, role: user.role } });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/auth/me', authMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select('-password');
    if (!user) return res.status(404).json({ error: 'User not found' });
    res.json(user);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.put('/auth/me', authMiddleware, async (req, res) => {
  try {
    const { name, bio, gender, password } = req.body;
    const updates = {};
    if (name) updates.name = name;
    if (bio !== undefined) updates.bio = bio;
    if (gender) updates.gender = gender;
    if (password) {
      if (password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });
      updates.password = await bcrypt.hash(password, 10);
    }
    const user = await User.findByIdAndUpdate(req.user.id, updates, { new: true }).select('-password');
    res.json({ message: 'Profile updated', user });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/auth/me', authMiddleware, async (req, res) => {
  try {
    await User.findByIdAndDelete(req.user.id);
    res.json({ message: 'Account deleted successfully' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ═══════════════════════════════════════════════════════════════════════════════
//  MESSAGE ROUTES (REST)
// ═══════════════════════════════════════════════════════════════════════════════

app.post('/message', async (req, res) => {
  try {
    const { name, email, message } = req.body;
    if (!name || !email || !message)
      return res.status(400).json({ error: 'Name, email and message are required' });
    let userId = null;
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
      try { userId = jwt.verify(authHeader.split(' ')[1], JWT_SECRET).id; } catch { }
    }
    const msg = await Message.create({ userId, name, email, message });
    res.status(201).json({ message: 'Message sent successfully', data: msg });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/message/:id', async (req, res) => {
  try {
    const messages = await Message.find({ userId: req.params.id }).sort({ createdAt: -1 });
    res.json({ count: messages.length, messages });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/messages', authMiddleware, async (req, res) => {
  try {
    const messages = await Message.find().sort({ createdAt: -1 }).populate('userId', 'name email');
    res.json({ count: messages.length, messages });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// NOTE: PUT /notes/:id is now handled by WebSocket below — not REST
// We keep a REST fallback just in case
app.put('/notes/:id', authMiddleware, async (req, res) => {
  try {
    const { notes, status } = req.body;
    const updates = {};
    if (notes !== undefined) updates.notes = notes;
    if (status !== undefined) updates.status = status;
    const msg = await Message.findByIdAndUpdate(req.params.id, updates, { new: true });
    if (!msg) return res.status(404).json({ error: 'Message not found' });
    res.json({ message: 'Message updated (via REST fallback)', data: msg });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/message/:id', authMiddleware, async (req, res) => {
  try {
    const msg = await Message.findByIdAndDelete(req.params.id);
    if (!msg) return res.status(404).json({ error: 'Message not found' });
    res.json({ message: 'Message deleted' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/', (req, res) => res.json({ status: 'NexaFlow API (WebSocket branch) is running 🚀' }));

// ═══════════════════════════════════════════════════════════════════════════════
//  HTTP SERVER — wraps Express so WebSocket can share the same port
// ═══════════════════════════════════════════════════════════════════════════════

const server = http.createServer(app);

// ═══════════════════════════════════════════════════════════════════════════════
//  WEBSOCKET SERVER
//
//  How it works:
//  1. Browser opens a WebSocket connection to ws://localhost:3000
//  2. Browser sends a JSON message like:
//     { type: "update_notes", id: "abc123", notes: "Replied!", status: "replied", token: "jwt..." }
//  3. Server receives it, verifies the JWT token, updates MongoDB
//  4. Server sends back a confirmation message to the browser
//  5. Server also BROADCASTS the update to ALL connected clients
//     (so if two browser tabs are open, both see the update live!)
// ═══════════════════════════════════════════════════════════════════════════════

const wss = new WebSocketServer({ server });

// Keep track of all connected clients
const clients = new Set();

wss.on('connection', (ws) => {
  // A new browser has connected
  clients.add(ws);
  console.log(`🔌 WebSocket client connected. Total: ${clients.size}`);

  // Send a welcome message to the browser
  ws.send(JSON.stringify({
    type: 'connected',
    message: 'WebSocket connection established with NexaFlow server'
  }));

  // Listen for messages FROM the browser
  ws.on('message', async (rawData) => {
    let parsed;

    // Step 1: Parse the incoming JSON
    try {
      parsed = JSON.parse(rawData);
    } catch {
      ws.send(JSON.stringify({ type: 'error', message: 'Invalid JSON' }));
      return;
    }

    console.log('📨 WebSocket message received:', parsed);

    // Step 2: Handle different message types
    // Right now we handle: update_notes and ping
    switch (parsed.type) {

      // ── UPDATE NOTES via WebSocket ──────────────────────────────────────────
      case 'update_notes': {
        const { id, notes, status, token } = parsed;

        // Validate token
        if (!token) {
          ws.send(JSON.stringify({ type: 'error', message: 'No token provided' }));
          return;
        }
        try {
          jwt.verify(token, JWT_SECRET); // throws if invalid
        } catch {
          ws.send(JSON.stringify({ type: 'error', message: 'Invalid or expired token' }));
          return;
        }

        // Validate message ID
        if (!id) {
          ws.send(JSON.stringify({ type: 'error', message: 'Message ID is required' }));
          return;
        }

        // Update in MongoDB
        try {
          const updates = {};
          if (notes  !== undefined) updates.notes  = notes;
          if (status !== undefined) updates.status = status;

          const updatedMsg = await Message.findByIdAndUpdate(id, updates, { new: true });

          if (!updatedMsg) {
            ws.send(JSON.stringify({ type: 'error', message: 'Message not found' }));
            return;
          }

          // Send success back to the sender
          const response = {
            type: 'notes_updated',
            message: 'Message updated successfully via WebSocket',
            data: updatedMsg
          };
          ws.send(JSON.stringify(response));

          // Broadcast to ALL other connected clients (live sync!)
          clients.forEach((client) => {
            if (client !== ws && client.readyState === 1) {
              client.send(JSON.stringify({
                type: 'notes_updated_broadcast',
                message: 'A message was updated',
                data: updatedMsg
              }));
            }
          });

          console.log(`✅ Message ${id} updated via WebSocket`);
        } catch (err) {
          ws.send(JSON.stringify({ type: 'error', message: err.message }));
        }
        break;
      }

      // ── PING (keep-alive check) ─────────────────────────────────────────────
      case 'ping': {
        ws.send(JSON.stringify({ type: 'pong', message: 'Server is alive!' }));
        break;
      }

      // ── UNKNOWN MESSAGE TYPE ────────────────────────────────────────────────
      default: {
        ws.send(JSON.stringify({ type: 'error', message: `Unknown type: ${parsed.type}` }));
      }
    }
  });

  // When the browser disconnects
  ws.on('close', () => {
    clients.delete(ws);
    console.log(`🔌 WebSocket client disconnected. Total: ${clients.size}`);
  });

  // Handle errors
  ws.on('error', (err) => {
    console.error('WebSocket error:', err);
    clients.delete(ws);
  });
});

// ─── Start ────────────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`🚀 HTTP  server running on http://localhost:${PORT}`);
  console.log(`🔌 WebSocket server running on ws://localhost:${PORT}`);
});
