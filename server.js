const express = require('express');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const Database = require('better-sqlite3');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'akademik-secret-key-change-me';
const GMAIL_USER = process.env.GMAIL_USER || '';
const GMAIL_PASS = process.env.GMAIL_PASS || '';
const BASE_URL = process.env.BASE_URL || 'http://localhost:3000';

// ── DATABASE ──────────────────────────────────────────────────
const db = new Database(path.join(__dirname, 'data.sqlite'));

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS reset_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used INTEGER DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS courses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    code TEXT,
    name TEXT NOT NULL,
    credit INTEGER DEFAULT 3,
    type TEXT DEFAULT 'Zorunlu',
    instructor TEXT,
    classroom TEXT,
    created_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS attendance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    course_id INTEGER NOT NULL,
    date TEXT NOT NULL,
    status TEXT NOT NULL,
    note TEXT DEFAULT '',
    created_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS grades (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    course_id INTEGER UNIQUE NOT NULL,
    vize REAL,
    final REAL,
    updated_at TEXT DEFAULT (datetime('now'))
  );
`);

// ── MIDDLEWARE ────────────────────────────────────────────────
app.use(express.json());
app.use(express.static(path.join(__dirname)));

function auth(req, res, next) {
  const header = req.headers['authorization'];
  if (!header) return res.status(401).json({ error: 'Token gerekli' });
  const token = header.replace('Bearer ', '');
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.userId = decoded.id;
    next();
  } catch {
    res.status(401).json({ error: 'Geçersiz token' });
  }
}

// ── MAIL ──────────────────────────────────────────────────────
function sendMail(to, subject, html) {
  if (!GMAIL_USER || !GMAIL_PASS) {
    console.log('Mail not configured. Would send to:', to, '\nSubject:', subject);
    return Promise.resolve();
  }
  const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: { user: GMAIL_USER, pass: GMAIL_PASS }
  });
  return transporter.sendMail({ from: `"Akademik Takip" <${GMAIL_USER}>`, to, subject, html });
}

// ── AUTH ROUTES ───────────────────────────────────────────────

// REGISTER
app.post('/api/register', async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password)
    return res.status(400).json({ error: 'Tüm alanlar zorunlu' });
  if (password.length < 6)
    return res.status(400).json({ error: 'Şifre en az 6 karakter olmalı' });

  const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (exists) return res.status(400).json({ error: 'Bu e-posta zaten kayıtlı' });

  const hash = await bcrypt.hash(password, 10);
  const result = db.prepare('INSERT INTO users (name, email, password) VALUES (?, ?, ?)').run(name, email, hash);

  const token = jwt.sign({ id: result.lastInsertRowid, email }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { id: result.lastInsertRowid, name, email } });
});

// LOGIN
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ error: 'E-posta ve şifre gerekli' });

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user) return res.status(400).json({ error: 'E-posta veya şifre hatalı' });

  const match = await bcrypt.compare(password, user.password);
  if (!match) return res.status(400).json({ error: 'E-posta veya şifre hatalı' });

  const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { id: user.id, name: user.name, email: user.email } });
});

// ME
app.get('/api/me', auth, (req, res) => {
  const user = db.prepare('SELECT id, name, email FROM users WHERE id = ?').get(req.userId);
  if (!user) return res.status(404).json({ error: 'Kullanıcı bulunamadı' });
  res.json(user);
});

// FORGOT PASSWORD
app.post('/api/forgot-password', (req, res) => {
  const { email } = req.body;
  if (!email) return res.status(400).json({ error: 'E-posta gerekli' });

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  // Always respond OK to prevent email enumeration
  if (!user) return res.json({ message: 'Eğer bu e-posta kayıtlıysa sıfırlama linki gönderildi.' });

  const token = crypto.randomBytes(32).toString('hex');
  const expires = new Date(Date.now() + 3600000).toISOString(); // 1 hour
  db.prepare('DELETE FROM reset_tokens WHERE user_id = ?').run(user.id);
  db.prepare('INSERT INTO reset_tokens (user_id, token, expires_at) VALUES (?, ?, ?)').run(user.id, token, expires);

  const resetLink = `${BASE_URL}/reset-password?token=${token}`;
  const html = `
    <div style="font-family:sans-serif;max-width:480px;margin:0 auto">
      <h2 style="color:#5b73f5">Şifre Sıfırlama</h2>
      <p>Merhaba <strong>${user.name}</strong>,</p>
      <p>Şifrenizi sıfırlamak için aşağıdaki butona tıklayın:</p>
      <a href="${resetLink}" style="display:inline-block;margin:20px 0;padding:12px 28px;background:#5b73f5;color:white;border-radius:8px;text-decoration:none;font-weight:700">Şifremi Sıfırla</a>
      <p style="color:#888;font-size:13px">Bu link 1 saat geçerlidir. Eğer bu isteği siz yapmadıysanız bu e-postayı yoksayabilirsiniz.</p>
    </div>
  `;

  sendMail(email, 'Şifre Sıfırlama — Akademik Takip', html)
    .catch(err => console.error('Mail error:', err));

  res.json({ message: 'Eğer bu e-posta kayıtlıysa sıfırlama linki gönderildi.' });
});

// RESET PASSWORD
app.post('/api/reset-password', async (req, res) => {
  const { token, password } = req.body;
  if (!token || !password)
    return res.status(400).json({ error: 'Token ve şifre gerekli' });
  if (password.length < 6)
    return res.status(400).json({ error: 'Şifre en az 6 karakter olmalı' });

  const record = db.prepare('SELECT * FROM reset_tokens WHERE token = ? AND used = 0').get(token);
  if (!record) return res.status(400).json({ error: 'Geçersiz veya süresi dolmuş link' });
  if (new Date(record.expires_at) < new Date())
    return res.status(400).json({ error: 'Link süresi dolmuş. Yeni bir link talep edin.' });

  const hash = await bcrypt.hash(password, 10);
  db.prepare('UPDATE users SET password = ? WHERE id = ?').run(hash, record.user_id);
  db.prepare('UPDATE reset_tokens SET used = 1 WHERE id = ?').run(record.id);

  res.json({ message: 'Şifreniz başarıyla güncellendi.' });
});

// ── DATA ROUTES ───────────────────────────────────────────────

// COURSES
app.get('/api/courses', auth, (req, res) => {
  const rows = db.prepare('SELECT * FROM courses WHERE user_id = ? ORDER BY id').all(req.userId);
  res.json(rows);
});
app.post('/api/courses', auth, (req, res) => {
  const { code, name, credit, type, instructor, classroom } = req.body;
  if (!name) return res.status(400).json({ error: 'Ders adı gerekli' });
  const r = db.prepare('INSERT INTO courses (user_id,code,name,credit,type,instructor,classroom) VALUES (?,?,?,?,?,?,?)')
    .run(req.userId, code||'', name, credit||3, type||'Zorunlu', instructor||'', classroom||'');
  res.json(db.prepare('SELECT * FROM courses WHERE id = ?').get(r.lastInsertRowid));
});
app.put('/api/courses/:id', auth, (req, res) => {
  const { code, name, credit, type, instructor, classroom } = req.body;
  db.prepare('UPDATE courses SET code=?,name=?,credit=?,type=?,instructor=?,classroom=? WHERE id=? AND user_id=?')
    .run(code, name, credit, type, instructor, classroom, req.params.id, req.userId);
  res.json({ ok: true });
});
app.delete('/api/courses/:id', auth, (req, res) => {
  db.prepare('DELETE FROM courses WHERE id = ? AND user_id = ?').run(req.params.id, req.userId);
  db.prepare('DELETE FROM attendance WHERE course_id = ? AND user_id = ?').run(req.params.id, req.userId);
  db.prepare('DELETE FROM grades WHERE course_id = ? AND user_id = ?').run(req.params.id, req.userId);
  res.json({ ok: true });
});

// ATTENDANCE
app.get('/api/attendance', auth, (req, res) => {
  const rows = db.prepare('SELECT * FROM attendance WHERE user_id = ? ORDER BY date DESC, id DESC').all(req.userId);
  res.json(rows);
});
app.post('/api/attendance', auth, (req, res) => {
  const { course_id, date, status, note } = req.body;
  if (!course_id || !date || !status) return res.status(400).json({ error: 'Eksik alan' });
  const r = db.prepare('INSERT INTO attendance (user_id,course_id,date,status,note) VALUES (?,?,?,?,?)')
    .run(req.userId, course_id, date, status, note||'');
  res.json(db.prepare('SELECT * FROM attendance WHERE id = ?').get(r.lastInsertRowid));
});
app.put('/api/attendance/:id', auth, (req, res) => {
  const { course_id, date, status, note } = req.body;
  db.prepare('UPDATE attendance SET course_id=?,date=?,status=?,note=? WHERE id=? AND user_id=?')
    .run(course_id, date, status, note||'', req.params.id, req.userId);
  res.json({ ok: true });
});
app.delete('/api/attendance/:id', auth, (req, res) => {
  db.prepare('DELETE FROM attendance WHERE id = ? AND user_id = ?').run(req.params.id, req.userId);
  res.json({ ok: true });
});

// GRADES
app.get('/api/grades', auth, (req, res) => {
  const rows = db.prepare('SELECT * FROM grades WHERE user_id = ?').all(req.userId);
  res.json(rows);
});
app.post('/api/grades', auth, (req, res) => {
  const { course_id, vize, final } = req.body;
  db.prepare(`INSERT INTO grades (user_id,course_id,vize,final) VALUES (?,?,?,?)
    ON CONFLICT(course_id) DO UPDATE SET vize=excluded.vize, final=excluded.final, updated_at=datetime('now')`)
    .run(req.userId, course_id, vize??null, final??null);
  res.json({ ok: true });
});

// ── FRONTEND ROUTES ───────────────────────────────────────────
app.get('/reset-password', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => console.log(`Akademik Takip running on port ${PORT}`));
