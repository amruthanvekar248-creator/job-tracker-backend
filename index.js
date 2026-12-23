require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const mysql = require('mysql2/promise');

const app = express();
app.use(cors({ origin: process.env.CLIENT_URL || 'http://localhost:5173' }));
app.use(express.json());

const db = mysql.createPool({
  host: process.env.DB_HOST, port: process.env.DB_PORT || 3306,
  user: process.env.DB_USER, password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME, dateStrings: true,
  allowPublicKeyRetrieval:true
});

const STATUSES = ['Wishlist', 'Applied', 'Interview', 'Offer', 'Rejected'];
const h = (fn) => (req, res) => fn(req, res).catch((e) => { console.error(e); res.status(500).json({ error: 'Something went wrong on the server' }); });
const sign = (u) => jwt.sign({ id: u.id }, process.env.JWT_SECRET, { expiresIn: '7d' });
const auth = (req, res, next) => {
  try { req.user = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), process.env.JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Please log in again' }); }
};

// ---------- Auth ----------
app.post('/api/auth/register', h(async (req, res) => {
  const { name, email, password } = req.body;
  if (!name?.trim() || !/^\S+@\S+\.\S+$/.test(email || '') || (password || '').length < 6)
    return res.status(400).json({ error: 'Enter a name, a valid email and a password of 6+ characters' });
  const [dup] = await db.query('SELECT id FROM users WHERE email = ?', [email.toLowerCase()]);
  if (dup.length) return res.status(409).json({ error: 'An account with this email already exists' });
  const hash = await bcrypt.hash(password, 10);
  const [r] = await db.query('INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)', [name.trim(), email.toLowerCase(), hash]);
  res.status(201).json({ token: sign({ id: r.insertId }), user: { id: r.insertId, name: name.trim(), email: email.toLowerCase() } });
}));

app.post('/api/auth/login', h(async (req, res) => {
  const { email, password } = req.body;
  const [rows] = await db.query('SELECT * FROM users WHERE email = ?', [(email || '').toLowerCase()]);
  const u = rows[0];
  if (!u || !(await bcrypt.compare(password || '', u.password_hash)))
    return res.status(401).json({ error: 'Email or password is incorrect' });
  res.json({ token: sign(u), user: { id: u.id, name: u.name, email: u.email } });
}));

// ---------- Applications (CRUD) ----------
const clean = (b) => ({
  company: (b.company || '').trim(), role: (b.role || '').trim(),
  status: STATUSES.includes(b.status) ? b.status : null,
  location: b.location?.trim() || null, job_url: b.job_url?.trim() || null,
  salary: b.salary?.trim() || null, applied_date: b.applied_date || null, notes: b.notes?.trim() || null,
});
const invalid = (d) => (!d.company || !d.role ? 'Company and role are required' : !d.status ? 'Choose a valid status' : null);

app.get('/api/applications', auth, h(async (req, res) => {
  const [rows] = await db.query('SELECT * FROM applications WHERE user_id = ? ORDER BY COALESCE(applied_date, created_at) DESC', [req.user.id]);
  res.json(rows);
}));

app.post('/api/applications', auth, h(async (req, res) => {
  const d = clean(req.body); const err = invalid(d);
  if (err) return res.status(400).json({ error: err });
  const [r] = await db.query('INSERT INTO applications SET ?, user_id = ?', [d, req.user.id]);
  const [rows] = await db.query('SELECT * FROM applications WHERE id = ?', [r.insertId]);
  res.status(201).json(rows[0]);
}));

app.put('/api/applications/:id', auth, h(async (req, res) => {
  const d = clean(req.body); const err = invalid(d);
  if (err) return res.status(400).json({ error: err });
  const [r] = await db.query('UPDATE applications SET ? WHERE id = ? AND user_id = ?', [d, req.params.id, req.user.id]);
  if (!r.affectedRows) return res.status(404).json({ error: 'Application not found' });
  const [rows] = await db.query('SELECT * FROM applications WHERE id = ?', [req.params.id]);
  res.json(rows[0]);
}));

app.delete('/api/applications/:id', auth, h(async (req, res) => {
  const [r] = await db.query('DELETE FROM applications WHERE id = ? AND user_id = ?', [req.params.id, req.user.id]);
  if (!r.affectedRows) return res.status(404).json({ error: 'Application not found' });
  res.json({ ok: true });
}));

app.listen(process.env.PORT || 5000, () => console.log('API running on port ' + (process.env.PORT || 5000)));
