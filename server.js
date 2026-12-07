// Deep Web Site EG - server (no dependencies). Needs Node 22.13+ (built-in SQLite).
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');
const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';
const SECRET = process.env.SECRET || crypto.randomBytes(32).toString('hex');
const PUBLIC = path.join(__dirname, 'public');

const db = new DatabaseSync(path.join(__dirname, 'data.db'));
db.exec(`
CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, name TEXT NOT NULL,
  phone TEXT NOT NULL, email TEXT, details TEXT, status TEXT NOT NULL DEFAULT 'new',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);`);
const q = {
  add: db.prepare('INSERT INTO orders(type,name,phone,email,details) VALUES(?,?,?,?,?)'),
  list: db.prepare('SELECT * FROM orders ORDER BY id DESC'),
  setStatus: db.prepare('UPDATE orders SET status=? WHERE id=?'),
  del: db.prepare('DELETE FROM orders WHERE id=?'),
  getCss: db.prepare("SELECT value FROM settings WHERE key='css'"),
  setCss: db.prepare("INSERT INTO settings(key,value) VALUES('css',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"),
};

const sign = v => crypto.createHmac('sha256', SECRET).update(v).digest('base64url');
const makeToken = () => { const e = String(Date.now() + 864e5); return e + '.' + sign(e); };
const isAdmin = req => {
  const m = /(?:^|;\s*)dws=([^;]+)/.exec(req.headers.cookie || ''); if (!m) return false;
  const [e, s] = m[1].split('.'); if (!e || !s || sign(e) !== s) return false;
  return Number(e) > Date.now();
};
const send = (res, code, body, type = 'application/json', extra = {}) => {
  res.writeHead(code, { 'Content-Type': type + '; charset=utf-8', 'X-Content-Type-Options': 'nosniff', ...extra });
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
};
const readJson = req => new Promise((ok, no) => {
  let d = ''; req.on('data', c => { d += c; if (d.length > 1e5) { no(new Error('big')); req.destroy(); } });
  req.on('end', () => { try { ok(JSON.parse(d || '{}')); } catch { no(new Error('json')); } });
});
const hits = new Map(); // simple rate limit: 10 requests / 10 min / IP for public orders + login
const limited = ip => { const n = Date.now(), a = (hits.get(ip) || []).filter(t => n - t < 6e5); a.push(n); hits.set(ip, a); return a.length > 10; };
const TYPES = ['website', 'menu', 'store'], STATUSES = ['new', 'in_progress', 'done', 'cancelled'];
const MIME = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };

http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x'), p = url.pathname, ip = req.socket.remoteAddress;
    if (p === '/custom.css') return send(res, 200, (q.getCss.get() || {}).value || '', 'text/css', { 'Cache-Control': 'no-cache' });

    if (p === '/api/orders' && req.method === 'POST') {
      if (limited(ip)) return send(res, 429, { error: 'too_many' });
      const b = await readJson(req), s = (v, n) => String(v || '').trim().slice(0, n);
      if (!TYPES.includes(b.type) || !s(b.name, 80) || !s(b.phone, 30)) return send(res, 400, { error: 'invalid' });
      const r = q.add.run(b.type, s(b.name, 80), s(b.phone, 30), s(b.email, 120), s(b.details, 3000));
      return send(res, 201, { ok: true, id: Number(r.lastInsertRowid) });
    }
    if (p === '/api/admin/login' && req.method === 'POST') {
      if (limited(ip)) return send(res, 429, { error: 'too_many' });
      const b = await readJson(req);
      const a = Buffer.from(sign(String(b.password || ''))), c = Buffer.from(sign(ADMIN_PASSWORD));
      if (!crypto.timingSafeEqual(a, c)) return send(res, 401, { error: 'bad_password' });
      return send(res, 200, { ok: true }, 'application/json', { 'Set-Cookie': `dws=${makeToken()}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400` });
    }
    if (p.startsWith('/api/admin/')) {
      if (!isAdmin(req)) return send(res, 401, { error: 'unauthorized' });
      if (p === '/api/admin/orders' && req.method === 'GET') return send(res, 200, q.list.all());
      if (p === '/api/admin/css') {
        if (req.method === 'GET') return send(res, 200, { css: (q.getCss.get() || {}).value || '' });
        if (req.method === 'PUT') { const b = await readJson(req); q.setCss.run(String(b.css || '').slice(0, 2e5)); return send(res, 200, { ok: true }); }
      }
      const m = /^\/api\/admin\/orders\/(\d+)$/.exec(p);
      if (m && req.method === 'PATCH') {
        const b = await readJson(req); if (!STATUSES.includes(b.status)) return send(res, 400, { error: 'invalid' });
        q.setStatus.run(b.status, Number(m[1])); return send(res, 200, { ok: true });
      }
      if (m && req.method === 'DELETE') { q.del.run(Number(m[1])); return send(res, 200, { ok: true }); }
      return send(res, 404, { error: 'not_found' });
    }
    // static files
    let f = p === '/' ? '/index.html' : p === '/admin' ? '/admin.html' : p;
    const full = path.normalize(path.join(PUBLIC, f));
    if (!full.startsWith(PUBLIC) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) return send(res, 404, 'Not found', 'text/plain');
    send(res, 200, fs.readFileSync(full), MIME[path.extname(full)] || 'application/octet-stream');
  } catch (e) { send(res, 400, { error: 'bad_request' }); }
}).listen(PORT, () => {
  console.log(`Deep Web Site EG running on http://localhost:${PORT}  |  admin: /admin`);
  if (!process.env.ADMIN_PASSWORD) console.log('WARNING: using default admin password "admin123". Set ADMIN_PASSWORD!');
});