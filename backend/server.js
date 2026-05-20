const express = require('express');
const cors = require('cors');
const initSqlJs = require('sql.js');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const dotenv = require('dotenv');
const rateLimit = require('express-rate-limit');
const fs = require('fs');

dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'hackshield_super_secret_key_change_me';

app.use(cors());
app.use(express.json());

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100
});
app.use(limiter);

let db;

initSqlJs().then(function(SQL) {
  db = new SQL.Database();
  
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    level TEXT DEFAULT 'Newbie',
    score INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
  
  db.run(`CREATE TABLE IF NOT EXISTS progress (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    lab_name TEXT NOT NULL,
    completed BOOLEAN DEFAULT 0,
    completed_at DATETIME
  )`);
  
  db.run(`CREATE TABLE IF NOT EXISTS flags (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    flag_code TEXT NOT NULL,
    collected_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
  
  const adminPassword = bcrypt.hashSync('admin123', 10);
  db.run(`INSERT OR IGNORE INTO users (id, username, password, level, score) VALUES (1, 'admin', ?, 'Elite', 100)`, [adminPassword]);
  
  const demoPassword = bcrypt.hashSync('demo123', 10);
  db.run(`INSERT OR IGNORE INTO users (id, username, password, level, score) VALUES (2, 'demo', ?, 'Hacker', 50)`, [demoPassword]);
  
  console.log('Database SQL.js siap!');
});

function getQuery(sql, params = []) {
  const stmt = db.prepare(sql);
  stmt.bind(params);
  const results = [];
  while (stmt.step()) results.push(stmt.getAsObject());
  stmt.free();
  return results;
}

function runQuery(sql, params = []) {
  const stmt = db.prepare(sql);
  stmt.bind(params);
  stmt.step();
  stmt.free();
  return db.exec("SELECT last_insert_rowid()");
}

app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Username dan password wajib diisi' });
  if (password.length < 4) return res.status(400).json({ error: 'Password minimal 4 karakter' });
  
  const hashedPassword = bcrypt.hashSync(password, 10);
  try {
    runQuery(`INSERT INTO users (username, password) VALUES (?, ?)`, [username, hashedPassword]);
    const users = getQuery(`SELECT id, username, level, score FROM users WHERE username = ?`, [username]);
    const user = users[0];
    const token = jwt.sign({ id: user.id, username }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user: { id: user.id, username, level: 'Newbie', score: 0 } });
  } catch(e) {
    res.status(400).json({ error: 'Username sudah terdaftar' });
  }
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const users = getQuery(`SELECT * FROM users WHERE username = ?`, [username]);
  const user = users[0];
  
  if (!user) return res.status(401).json({ error: 'Username atau password salah' });
  const validPassword = bcrypt.compareSync(password, user.password);
  if (!validPassword) return res.status(401).json({ error: 'Username atau password salah' });
  
  const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { id: user.id, username: user.username, level: user.level, score: user.score } });
});

const authenticate = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Akses ditolak' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch(err) {
    res.status(401).json({ error: 'Token tidak valid' });
  }
};

app.post('/api/lab/sqli', authenticate, (req, res) => {
  const { input } = req.body;
  const sqliPatterns = ["' OR '1'='1", "' OR 1=1--", "admin'--", "' UNION SELECT"];
  const isInjection = sqliPatterns.some(pattern => input && input.toLowerCase().includes(pattern.toLowerCase()));
  
  if (isInjection) {
    runQuery(`INSERT OR REPLACE INTO progress (user_id, lab_name, completed, completed_at) VALUES (?, 'SQL Injection', 1, CURRENT_TIMESTAMP)`, [req.user.id]);
    res.json({ success: true, message: '🔥 SQL Injection Berhasil! Flag: SQLI_3ASY_P34SY' });
  } else {
    res.json({ success: false, message: '❌ Gagal. Coba gunakan: `\' OR \'1\'=\'1`' });
  }
});

app.post('/api/lab/xss', authenticate, (req, res) => {
  const { comment } = req.body;
  const xssPatterns = ["<script>", "alert(", "onerror=", "javascript:"];
  const isXSS = xssPatterns.some(pattern => comment && comment.toLowerCase().includes(pattern.toLowerCase()));
  
  if (isXSS) {
    runQuery(`INSERT OR REPLACE INTO progress (user_id, lab_name, completed, completed_at) VALUES (?, 'XSS', 1, CURRENT_TIMESTAMP)`, [req.user.id]);
    res.json({ success: true, message: '🔥 XSS Berhasil! Flag: XSS_4L3RT_AL3RT' });
  } else {
    res.json({ success: false, message: '❌ Coba masukkan: `<script>alert("Hack")</script>`' });
  }
});

app.post('/api/lab/idor', authenticate, (req, res) => {
  const { requestedUserId } = req.body;
  if (requestedUserId && requestedUserId !== req.user.id) {
    runQuery(`INSERT OR REPLACE INTO progress (user_id, lab_name, completed, completed_at) VALUES (?, 'IDOR', 1, CURRENT_TIMESTAMP)`, [req.user.id]);
    res.json({ success: true, message: `🔥 IDOR Berhasil! Flag: IDOR_1S_CR4ZY` });
  } else {
    res.json({ success: false, message: '❌ Coba ganti parameter ID ke angka lain (misal: 2, 3)' });
  }
});

app.post('/api/lab/cmd', authenticate, (req, res) => {
  const { command } = req.body;
  const cmdPatterns = [";", "&&", "|", "ls", "dir", "cat"];
  const isCmdInjection = cmdPatterns.some(pattern => command && command.includes(pattern));
  
  if (isCmdInjection) {
    runQuery(`INSERT OR REPLACE INTO progress (user_id, lab_name, completed, completed_at) VALUES (?, 'Command Injection', 1, CURRENT_TIMESTAMP)`, [req.user.id]);
    res.json({ success: true, message: '🔥 Command Injection Berhasil! Flag: CMD_INJECT_1S_P0W3R' });
  } else {
    res.json({ success: false, message: '❌ Coba gunakan `; ls`' });
  }
});

const flagList = [
  'FLAG{HTML_CSS_JS_MASTER}', 'FLAG{COOKIE_MONSTER_NOM_NOM}', 'FLAG{CONSOLE_LOG_IS_YOUR_FRIEND}',
  'FLAG{SQLI_3ASY_P34SY}', 'FLAG{XSS_4L3RT_AL3RT}', 'FLAG{IDOR_1S_CR4ZY}',
  'FLAG{CMD_INJECT_1S_P0W3R}', 'FLAG{LOCAL_STORAGE_IS_NOT_SECURE}'
];

app.post('/api/ctf/submit', authenticate, (req, res) => {
  const { flagCode } = req.body;
  if (!flagList.includes(flagCode)) return res.json({ success: false, message: 'Flag salah!' });
  
  const existing = getQuery(`SELECT * FROM flags WHERE user_id = ? AND flag_code = ?`, [req.user.id, flagCode]);
  if (existing.length > 0) return res.json({ success: false, message: 'Flag sudah diambil!' });
  
  runQuery(`INSERT INTO flags (user_id, flag_code) VALUES (?, ?)`, [req.user.id, flagCode]);
  runQuery(`UPDATE users SET score = score + 10 WHERE id = ?`, [req.user.id]);
  
  const flagCount = getQuery(`SELECT COUNT(*) as total FROM flags WHERE user_id = ?`, [req.user.id]);
  let newLevel = 'Newbie';
  if (flagCount[0].total >= 6) newLevel = 'Elite';
  else if (flagCount[0].total >= 4) newLevel = 'Hacker';
  else if (flagCount[0].total >= 2) newLevel = 'Advanced';
  runQuery(`UPDATE users SET level = ? WHERE id = ?`, [newLevel, req.user.id]);
  
  res.json({ success: true, message: `✅ Flag benar! +10 poin. Level: ${newLevel}` });
});

app.get('/api/ctf/flags', authenticate, (req, res) => {
  const flags = getQuery(`SELECT flag_code FROM flags WHERE user_id = ?`, [req.user.id]);
  res.json({ collectedFlags: flags.map(f => f.flag_code), flagHints: flagList.map(f => ({ code: f, hint: 'Cari di source code atau console' })) });
});

app.get('/api/user/profile', authenticate, (req, res) => {
  const user = getQuery(`SELECT id, username, level, score FROM users WHERE id = ?`, [req.user.id]);
  const progress = getQuery(`SELECT lab_name, completed FROM progress WHERE user_id = ?`, [req.user.id]);
  const flagCount = getQuery(`SELECT COUNT(*) as flagsFound FROM flags WHERE user_id = ?`, [req.user.id]);
  res.json({ user: user[0], progress, flagsFound: flagCount[0]?.flagsFound || 0 });
});

app.listen(PORT, () => {
  console.log(`🔥 HackShield Backend running on port ${PORT}`);
});
