const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'nexora.sqlite');
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');

db.exec(`
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  phone TEXT NOT NULL,
  email TEXT,
  service TEXT NOT NULL,
  price INTEGER NOT NULL,
  details TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'جديد',
  created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
`);

const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;
if (!ADMIN_PASSWORD || !SESSION_SECRET) {
  console.warn('WARNING: Set ADMIN_PASSWORD and SESSION_SECRET environment variables before public deployment.');
}

app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));
app.use(session({
  name: 'nexora.sid',
  secret: SESSION_SECRET || 'local-development-only-change-this',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 1000 * 60 * 60 * 8 }
}));
app.use('/api/orders', rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false }));
app.use(express.static(path.join(__dirname, 'public')));

const services = {
  'تصميم جرافيك': 50,
  'تصميم ثلاثي الأبعاد 3D': 200,
  'إعلان تجاري': 50,
  'تصميم فيديو': 100,
  'خدمات الذكاء الاصطناعي': 75,
  'تصميم معماري 3D': 250
};

const requireAdmin = (req, res, next) => {
  if (!req.session.admin) return res.status(401).json({ error: 'يلزم تسجيل الدخول' });
  next();
};

app.get('/api/services', (req, res) => res.json(services));

app.post('/api/orders', (req, res) => {
  const { name, phone, email = '', service, details } = req.body || {};
  if (![name, phone, service, details].every(v => typeof v === 'string' && v.trim())) {
    return res.status(400).json({ error: 'يرجى تعبئة جميع الحقول المطلوبة' });
  }
  if (!Object.prototype.hasOwnProperty.call(services, service)) {
    return res.status(400).json({ error: 'الخدمة المختارة غير صحيحة' });
  }
  if (name.trim().length > 100 || phone.trim().length > 30 || email.length > 150 || details.trim().length > 3000) {
    return res.status(400).json({ error: 'بعض البيانات أطول من المسموح' });
  }
  const info = db.prepare(`INSERT INTO orders (name, phone, email, service, price, details)
    VALUES (?, ?, ?, ?, ?, ?)`).run(name.trim(), phone.trim(), email.trim(), service, services[service], details.trim());
  res.status(201).json({ ok: true, orderId: info.lastInsertRowid });
});

app.post('/api/admin/login', async (req, res) => {
  const { username, password } = req.body || {};
  if (!ADMIN_PASSWORD) return res.status(503).json({ error: 'إعداد كلمة مرور الإدارة غير مكتمل' });
  const validUser = username === ADMIN_USERNAME;
  const validPassword = await bcrypt.compare(String(password || ''), ADMIN_PASSWORD).catch(() => false);
  if (!validUser || !validPassword) return res.status(401).json({ error: 'بيانات الدخول غير صحيحة' });
  req.session.admin = true;
  res.json({ ok: true });
});

app.post('/api/admin/logout', requireAdmin, (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/admin/me', (req, res) => res.json({ authenticated: !!req.session.admin }));

app.get('/api/admin/orders', requireAdmin, (req, res) => {
  const rows = db.prepare('SELECT * FROM orders ORDER BY id DESC').all();
  res.json(rows);
});

app.patch('/api/admin/orders/:id', requireAdmin, (req, res) => {
  const allowed = ['جديد', 'قيد التنفيذ', 'مكتمل', 'ملغي'];
  const { status } = req.body || {};
  if (!allowed.includes(status)) return res.status(400).json({ error: 'حالة الطلب غير صحيحة' });
  const result = db.prepare('UPDATE orders SET status = ? WHERE id = ?').run(status, Number(req.params.id));
  if (!result.changes) return res.status(404).json({ error: 'الطلب غير موجود' });
  res.json({ ok: true });
});

app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

app.listen(PORT, '0.0.0.0', () => console.log(`NEXORA running on port ${PORT}`));
