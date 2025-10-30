# fullstack10.2
// blogApp.js
// All-in-one Blog Platform with Users, Posts, Comments and JWT auth
// Run: MONGODB_URI=mongodb://127.0.0.1:27017/blogDB node blogApp.js

require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const bodyParser = require('body-parser');

const app = express();
app.use(bodyParser.json());

// ---------- Config ----------
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/blogDB';
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'SUPER_SECRET_KEY_CHANGE_ME';
const SALT_ROUNDS = 10;

// ---------- Connect DB ----------
mongoose.connect(MONGODB_URI, { useNewUrlParser: true, useUnifiedTopology: true })
  .then(() => console.log('✅ MongoDB connected'))
  .catch(err => { console.error('MongoDB connection error', err); process.exit(1); });

// ---------- Schemas & Models ----------

// User: username (unique), email (unique), password (hashed), bio, avatarUrl
const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true, lowercase: true, trim: true },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  password: { type: String, required: true },
  bio: String,
  avatarUrl: String
}, { timestamps: true });

userSchema.methods.toJSON = function() {
  const obj = this.toObject();
  delete obj.password;
  return obj;
};

const User = mongoose.model('User', userSchema);

// Comment embedded document schema or separate model? We'll use a separate model referencing post and author.
const commentSchema = new mongoose.Schema({
  author: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  post: { type: mongoose.Schema.Types.ObjectId, ref: 'Post', required: true },
  content: { type: String, required: true },
}, { timestamps: true });
const Comment = mongoose.model('Comment', commentSchema);

// Post model: title, body, tags, author ref, comments counted
const postSchema = new mongoose.Schema({
  title: { type: String, required: true },
  body: { type: String, required: true },
  tags: [String],
  author: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true }
}, { timestamps: true });

const Post = mongoose.model('Post', postSchema);

// ---------- Middleware: Auth ----------
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return res.status(401).json({ error: 'Missing Authorization header' });
  const parts = authHeader.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') return res.status(401).json({ error: 'Malformed Authorization header' });
  const token = parts[1];
  jwt.verify(token, JWT_SECRET, (err, payload) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired token' });
    req.user = payload; // payload contains { id, username, iat, exp }
    next();
  });
}

// ---------- Helpers ----------
async function hashPassword(password) {
  return bcrypt.hash(password, SALT_ROUNDS);
}
async function comparePassword(password, hash) {
  return bcrypt.compare(password, hash);
}
function generateToken(user) {
  return jwt.sign({ id: user._id, username: user.username }, JWT_SECRET, { expiresIn: '6h' });
}

// ---------- Routes ----------

// --- Auth: register & login ---
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, email, password, bio, avatarUrl } = req.body;
    if (!username || !email || !password) return res.status(400).json({ error: 'username, email and password required' });
    const exists = await User.findOne({ $or: [{ username: username.toLowerCase() }, { email: email.toLowerCase() }] });
    if (exists) return res.status(409).json({ error: 'username or email already exists' });

    const hashed = await hashPassword(password);
    const user = new User({ username, email, password: hashed, bio, avatarUrl });
    await user.save();
    const token = generateToken(user);
    res.status(201).json({ message: 'User created', user: user.toJSON(), token });
  } catch (err) {
    console.error('Register error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { emailOrUsername, password } = req.body;
    if (!emailOrUsername || !password) return res.status(400).json({ error: 'emailOrUsername and password required' });

    const user = await User.findOne({
      $or: [{ email: emailOrUsername.toLowerCase() }, { username: emailOrUsername.toLowerCase() }]
    });
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });

    const match = await comparePassword(password, user.password);
    if (!match) return res.status(401).json({ error: 'Invalid credentials' });

    const token = generateToken(user);
    res.json({ message: 'Login successful', user: user.toJSON(), token });
  } catch (err) {
    console.error('Login error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// --- User endpoints ---
app.get('/api/users/me', authenticateToken, async (req, res) => {
  const user = await User.findById(req.user.id).lean();
  if (!user) return res.status(404).json({ error: 'User not found' });
  delete user.password;
  res.json(user);
});

app.get('/api/users/:username', async (req, res) => {
  const username = req.params.username.toLowerCase();
  const user = await User.findOne({ username }).lean();
  if (!user) return res.status(404).json({ error: 'User not found' });
  delete user.password;
  res.json(user);
});

app.put('/api/users/me', authenticateToken, async (req, res) => {
  try {
    const updates = {};
    const allowed = ['bio', 'avatarUrl'];
    allowed.forEach(k => { if (req.body[k] !== undefined) updates[k] = req.body[k]; });
    const updated = await User.findByIdAndUpdate(req.user.id, updates, { new: true }).lean();
    if (!updated) return res.status(404).json({ error: 'User not found' });
    delete updated.password;
    res.json({ message: 'Profile updated', user: updated });
  } catch (err) {
    console.error('Update profile error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// --- Posts ---
// Create post
app.post('/api/posts', authenticateToken, async (req, res) => {
  try {
    const { title, body, tags } = req.body;
    if (!title || !body) return res.status(400).json({ error: 'title and body required' });
    const post = new Post({ title, body, tags: Array.isArray(tags) ? tags : (tags ? [tags] : []), author: req.user.id });
    await post.save();
    const populated = await Post.findById(post._id).populate('author', 'username avatarUrl');
    res.status(201).json(populated);
  } catch (err) {
    console.error('Create post error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// List posts with optional search/tag and pagination
app.get('/api/posts', async (req, res) => {
  try {
    const { page = 1, limit = 10, tag, q } = req.query;
    const filter = {};
    if (tag) filter.tags = tag;
    if (q) filter.$or = [{ title: new RegExp(q, 'i') }, { body: new RegExp(q, 'i') }];

    const skip = (Math.max(1, Number(page)) - 1) * Math.max(1, Number(limit));
    const posts = await Post.find(filter)
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(Math.max(1, Number(limit)))
      .populate('author', 'username avatarUrl')
      .lean();

    // add comment count for each
    const postIds = posts.map(p => p._id);
    const counts = await Comment.aggregate([
      { $match: { post: { $in: postIds } } },
      { $group: { _id: '$post', count: { $sum: 1 } } }
    ]);
    const countMap = {};
    counts.forEach(c => countMap[c._id.toString()] = c.count);
    posts.forEach(p => p.commentCount = countMap[p._id.toString()] || 0);

    res.json(posts);
  } catch (err) {
    console.error('List posts error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Get single post with comments
app.get('/api/posts/:id', async (req, res) => {
  try {
    const post = await Post.findById(req.params.id)
      .populate('author', 'username avatarUrl')
      .lean();
    if (!post) return res.status(404).json({ error: 'Post not found' });

    const comments = await Comment.find({ post: post._id }).populate('author', 'username avatarUrl').sort({ createdAt: 1 }).lean();
    res.json({ ...post, comments });
  } catch (err) {
    console.error('Get post error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Update post (only author)
app.put('/api/posts/:id', authenticateToken, async (req, res) => {
  try {
    const post = await Post.findById(req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found' });
    if (post.author.toString() !== req.user.id) return res.status(403).json({ error: 'Not authorized' });

    const allowed = ['title', 'body', 'tags'];
    allowed.forEach(k => { if (req.body[k] !== undefined) post[k] = req.body[k]; });
    await post.save();
    const populated = await Post.findById(post._id).populate('author', 'username avatarUrl');
    res.json(populated);
  } catch (err) {
    console.error('Update post error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Delete post (only author)
app.delete('/api/posts/:id', authenticateToken, async (req, res) => {
  try {
    const post = await Post.findById(req.params.id);
    if (!post) return res.status(404).json({ error: 'Post not found' });
    if (post.author.toString() !== req.user.id) return res.status(403).json({ error: 'Not authorized' });

    await Comment.deleteMany({ post: post._id }); // cascade remove comments
    await post.remove();
    res.json({ message: 'Post deleted' });
  } catch (err) {
    console.error('Delete post error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// --- Comments ---
// Add comment to post
app.post('/api/posts/:id/comments', authenticateToken, async (req, res) => {
  try {
    const postId = req.params.id;
    const { content } = req.body;
    if (!content) return res.status(400).json({ error: 'content required' });

    const post = await Post.findById(postId);
    if (!post) return res.status(404).json({ error: 'Post not found' });

    const comment = new Comment({ author: req.user.id, post: postId, content });
    await comment.save();
    const populated = await Comment.findById(comment._id).populate('author', 'username avatarUrl');
    res.status(201).json(populated);
  } catch (err) {
    console.error('Add comment error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Delete comment (only comment author or post author)
app.delete('/api/posts/:postId/comments/:commentId', authenticateToken, async (req, res) => {
  try {
    const { postId, commentId } = req.params;
    const comment = await Comment.findById(commentId);
    if (!comment) return res.status(404).json({ error: 'Comment not found' });
    if (comment.post.toString() !== postId) return res.status(400).json({ error: 'Comment mismatch' });

    const post = await Post.findById(postId);
    if (!post) return res.status(404).json({ error: 'Post not found' });

    const isCommentAuthor = comment.author.toString() === req.user.id;
    const isPostAuthor = post.author.toString() === req.user.id;
    if (!isCommentAuthor && !isPostAuthor) return res.status(403).json({ error: 'Not authorized' });

    await comment.remove();
    res.json({ message: 'Comment deleted' });
  } catch (err) {
    console.error('Delete comment error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ---------- Simple home route ----------
app.get('/', (req, res) => {
  res.send(`<h2>Blog Platform API</h2>
  <p>Use /api/auth/register /api/auth/login /api/posts etc. See README in code comments.</p>`);
});

// ---------- Start Server ----------
// Note: declare models after definition to avoid linter errors
async function start() {
  // Ensure indexes
  await User.init();
  await Post.init();
  await Comment.init();

  app.listen(PORT, () => console.log(`🚀 Server listening on http://localhost:${PORT}`));
}

start().catch(err => {
  console.error('Start error', err);
  process.exit(1);
});

// ---------- End of file ----------
