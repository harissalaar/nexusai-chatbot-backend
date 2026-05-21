// ============================================================
// NexusAI Backend Server
// Node.js + Express + PostgreSQL + JWT Auth
// Port: 5000
// ============================================================

const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
const PORT = 5000;
const JWT_SECRET = process.env.JWT_SECRET;

app.use(cors());
app.use(express.json());

// ── PostgreSQL Connection ──
const pool = new Pool({
  user: "postgres",
  host: "localhost",
  database: "chatbot_db",
  password: process.env.DB_PASSWORD,
  port: 5432,
});

pool.connect((err) => {
  if (err) console.error("DB Error:", err);
  else console.log("✅ PostgreSQL Connected!");
});

// ============================================================
// AUTH ROUTES
// ============================================================

app.post("/signup", async (req, res) => {
  const { name, email, password } = req.body;
  try {
    const existing = await pool.query("SELECT * FROM users WHERE email = $1", [email]);
    if (existing.rows.length > 0) return res.json({ success: false, error: "Email already exists!" });
    const hashedPassword = await bcrypt.hash(password, 10);
    const result = await pool.query(
      "INSERT INTO users (name, email, password) VALUES ($1, $2, $3) RETURNING id, name, email",
      [name, email, hashedPassword]
    );
    const user = result.rows[0];
    const token = jwt.sign({ id: user.id }, JWT_SECRET);
    res.json({ success: true, user, token });
  } catch (err) {
    res.json({ success: false, error: err.message });
  }
});

app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  try {
    const result = await pool.query("SELECT * FROM users WHERE email = $1", [email]);
    if (result.rows.length === 0) return res.json({ success: false, error: "Invalid email or password!" });
    const user = result.rows[0];
    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.json({ success: false, error: "Invalid email or password!" });
    const token = jwt.sign({ id: user.id }, JWT_SECRET);
    res.json({ success: true, user: { id: user.id, name: user.name, email: user.email }, token });
  } catch (err) {
    res.json({ success: false, error: err.message });
  }
});

// ============================================================
// TOKEN VERIFY MIDDLEWARE
// ============================================================

const verifyToken = (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.json({ success: false, error: "No token!" });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.json({ success: false, error: "Invalid token!" });
  }
};

// ============================================================
// CHAT ROUTES
// ============================================================

app.get("/chats", verifyToken, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT * FROM chats WHERE user_id = $1 ORDER BY created_at DESC",
      [req.user.id]
    );
    res.json({ success: true, chats: result.rows });
  } catch (err) {
    res.json({ success: false, error: err.message });
  }
});

app.post("/chats", verifyToken, async (req, res) => {
  const { name } = req.body;
  try {
    const result = await pool.query(
      "INSERT INTO chats (user_id, name) VALUES ($1, $2) RETURNING *",
      [req.user.id, name || "New Chat"]
    );
    res.json({ success: true, chat: result.rows[0] });
  } catch (err) {
    res.json({ success: false, error: err.message });
  }
});

app.put("/chats/:id", verifyToken, async (req, res) => {
  const { name } = req.body;
  try {
    await pool.query(
      "UPDATE chats SET name = $1 WHERE id = $2 AND user_id = $3",
      [name, req.params.id, req.user.id]
    );
    res.json({ success: true });
  } catch (err) {
    res.json({ success: false, error: err.message });
  }
});

app.delete("/chats/:id", verifyToken, async (req, res) => {
  try {
    await pool.query("DELETE FROM messages WHERE chat_id = $1", [req.params.id]);
    await pool.query("DELETE FROM chats WHERE id = $1 AND user_id = $2", [req.params.id, req.user.id]);
    res.json({ success: true });
  } catch (err) {
    res.json({ success: false, error: err.message });
  }
});

// ============================================================
// MESSAGE ROUTES
// ============================================================

app.get("/chats/:id/messages", verifyToken, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT * FROM messages WHERE chat_id = $1 ORDER BY created_at ASC",
      [req.params.id]
    );
    res.json({ success: true, messages: result.rows });
  } catch (err) {
    res.json({ success: false, error: err.message });
  }
});

app.post("/chats/:id/messages", verifyToken, async (req, res) => {
  const { role, content } = req.body;
  try {
    const result = await pool.query(
      "INSERT INTO messages (chat_id, role, content) VALUES ($1, $2, $3) RETURNING *",
      [req.params.id, role, content]
    );
    res.json({ success: true, message: result.rows[0] });
  } catch (err) {
    res.json({ success: false, error: err.message });
  }
});

// ── Start Server ──
app.listen(PORT, () => {
  console.log(`🚀 NexusAI Backend running on http://localhost:${PORT}`);
});