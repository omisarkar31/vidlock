const express = require('express'), Database = require('better-sqlite3'), multer = require('multer');
const crypto = require('crypto'), path = require('path'), fs = require('fs');

const PORT = process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const PROD = process.env.NODE_ENV === 'production';
const DAY = 864e5;
for (const d of ['videos', 'thumbs']) fs.mkdirSync(path.join(DATA, d), { recursive: true });

const db = new Database(path.join(DATA, 'app.db'));
db.pragma('journal_mode = WAL');
db.exec(`
create table if not exists users(id integer primary key, name text unique, hash text, salt text, admin integer default 0, tgid integer unique);
create table if not exists credits(tgid integer primary key, n integer default 0);
create table if not exists sessions(token text primary key, uid integer, exp integer);
create table if not exists videos(id integer primary key, title text, thumb text, file text, ad_link text, ad_count integer, ad_min real, created integer);
create table if not exists unlocks(uid integer, vid integer, until integer, primary key(uid, vid));
create table if not exists ads(uid integer, vid integer, done integer default 0, pending integer, primary key(uid, vid));
`);

const hash = (p, s) => crypto.scryptSync(p, s, 64).toString('hex');
function addUser(name, pass, admin = 0) {
  const salt = crypto.randomBytes(16).toString('hex');
  return db.prepare('insert into users(name,hash,salt,admin) values(?,?,?,?)').run(name, hash(pass, salt), salt, admin);
}
if (process.env.ADMIN_USER && process.env.ADMIN_PASS &&
    !db.prepare('select 1 from users where name=?').get(process.env.ADMIN_USER)) {
  addUser(process.env.ADMIN_USER, process.env.ADMIN_PASS, 1);
  console.log('Admin created:', process.env.ADMIN_USER);
}

// ---- Telegram Mini App ----
const BOT = process.env.BOT_TOKEN || '';
const SECRET = process.env.SESSION_SECRET || BOT || crypto.randomBytes(32).toString('hex');
const ADSGRAM_BLOCK = process.env.ADSGRAM_BLOCK_ID || '';
const ADSGRAM_SECRET = process.env.ADSGRAM_SECRET || '';
function tgUser(initData) {
  if (!BOT || !initData) return null;
  const p = new URLSearchParams(initData), h = p.get('hash');
  if (!h) return null; p.delete('hash');
  const str = [...p.entries()].sort(([a], [b]) => a < b ? -1 : 1).map(([k, v]) => k + '=' + v).join('\n');
  const key = crypto.createHmac('sha256', 'WebAppData').update(BOT).digest();
  const calc = crypto.createHmac('sha256', key).update(str).digest('hex');
  if (calc.length !== h.length || !crypto.timingSafeEqual(Buffer.from(calc), Buffer.from(h))) return null;
  if (Date.now() / 1e3 - (+p.get('auth_date') || 0) > 86400) return null;
  try { return JSON.parse(p.get('user')); } catch { return null; }
}
function tgLogin(u) {
  let r = db.prepare('select * from users where tgid=?').get(u.id);
  if (!r) {
    const i = db.prepare('insert into users(name,hash,salt,admin,tgid) values(?,?,?,0,?)')
      .run('tg_' + u.id, crypto.randomBytes(16).toString('hex'), 'x', u.id);
    r = db.prepare('select * from users where id=?').get(i.lastInsertRowid);
  }
  return { id: r.id, name: r.name, admin: !!r.admin, tgid: u.id };
}
const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('hex').slice(0, 32);
const streamTok = (uid, vid) => { const p = uid + '.' + vid + '.' + (Date.now() + 6 * 3600e3); return p + '.' + sign(p); };

const app = express();
app.set('trust proxy', 1);
app.use(express.json());

// ---- auth ----
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim().split('=')).filter(x => x[0]));
function auth(req, res, next) {
  const tg = tgUser(req.headers['x-init-data']);
  if (tg) { req.user = tgLogin(tg); return next(); }
  const t = cookies(req).sid;
  const s = t && db.prepare('select s.uid, u.name, u.admin, u.tgid from sessions s join users u on u.id=s.uid where s.token=? and s.exp>?').get(t, Date.now());
  req.user = s ? { id: s.uid, name: s.name, admin: !!s.admin, tgid: s.tgid } : null;
  next();
}
const need = (req, res, next) => req.user ? next() : res.status(401).json({ error: 'লগইন করুন' });
const needAdmin = (req, res, next) => req.user && req.user.admin ? next() : res.status(403).json({ error: 'শুধু অ্যাডমিন' });
app.use(auth);

const tries = new Map();
function limited(ip) {
  const now = Date.now(), a = (tries.get(ip) || []).filter(t => now - t < 15 * 60e3);
  a.push(now); tries.set(ip, a); return a.length > 20;
}
function startSession(res, uid) {
  const token = crypto.randomBytes(32).toString('hex'), exp = Date.now() + 30 * DAY;
  db.prepare('insert into sessions values(?,?,?)').run(token, uid, exp);
  res.setHeader('Set-Cookie', `sid=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${30 * 86400}${PROD ? '; Secure' : ''}`);
}
app.post('/api/register', (req, res) => {
  if (limited(req.ip)) return res.status(429).json({ error: 'অনেক চেষ্টা, পরে আবার করুন' });
  const { name, pass } = req.body || {};
  if (!/^[\w.]{3,24}$/.test(name || '') || (pass || '').length < 6) return res.status(400).json({ error: 'নাম ৩-২৪ অক্ষর (ইংরেজি/সংখ্যা), পাসওয়ার্ড কমপক্ষে ৬' });
  try { const r = addUser(name, pass); startSession(res, r.lastInsertRowid); res.json({ ok: 1 }); }
  catch { res.status(400).json({ error: 'এই নাম আগে থেকেই আছে' }); }
});
app.post('/api/login', (req, res) => {
  if (limited(req.ip)) return res.status(429).json({ error: 'অনেক চেষ্টা, পরে আবার করুন' });
  const { name, pass } = req.body || {};
  const u = db.prepare('select * from users where name=?').get(name || '');
  if (!u || !crypto.timingSafeEqual(Buffer.from(hash(pass || '', u.salt)), Buffer.from(u.hash))) return res.status(400).json({ error: 'নাম বা পাসওয়ার্ড ভুল' });
  startSession(res, u.id); res.json({ ok: 1 });
});
app.post('/api/logout', (req, res) => {
  const t = cookies(req).sid; if (t) db.prepare('delete from sessions where token=?').run(t);
  res.setHeader('Set-Cookie', 'sid=; Path=/; Max-Age=0'); res.json({ ok: 1 });
});
app.get('/api/config', (req, res) => res.json({ adsgram: ADSGRAM_BLOCK || null }));
// Adsgram Reward URL: https://YOUR_DOMAIN/api/adsgram?userid=[userId]&secret=ADSGRAM_SECRET
app.get('/api/adsgram', (req, res) => {
  const a = Buffer.from(String(req.query.secret || '')), b = Buffer.from(ADSGRAM_SECRET);
  if (!ADSGRAM_SECRET || a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(403).end();
  const id = parseInt(req.query.userid); if (!id) return res.status(400).end();
  db.prepare('insert into credits(tgid,n) values(?,1) on conflict(tgid) do update set n=n+1').run(id);
  res.json({ ok: 1 });
});
app.get('/api/me', (req, res) => res.json({ user: req.user }));

// ---- user: videos & ad flow ----
app.get('/api/videos', need, (req, res) => {
  const now = Date.now();
  const rows = db.prepare('select * from videos order by id desc').all();
  res.json(rows.map(v => {
    const u = db.prepare('select until from unlocks where uid=? and vid=?').get(req.user.id, v.id);
    const a = db.prepare('select done from ads where uid=? and vid=?').get(req.user.id, v.id);
    return { id: v.id, title: v.title, thumb: '/thumbs/' + v.thumb, adCount: v.ad_count, adMin: v.ad_min,
      done: a ? a.done : 0, remaining: u && u.until > now ? u.until - now : 0,
      stream: u && u.until > now ? '/api/stream/' + v.id + '?t=' + streamTok(req.user.id, v.id) : null };
  }));
});
app.post('/api/ad/start', need, (req, res) => {
  const v = db.prepare('select * from videos where id=?').get(+req.body.videoId);
  if (!v) return res.status(404).json({ error: 'ভিডিও নেই' });
  db.prepare('insert into ads(uid,vid,done,pending) values(?,?,0,?) on conflict(uid,vid) do update set pending=excluded.pending')
    .run(req.user.id, v.id, Date.now());
  res.json({ adLink: v.ad_link, seconds: Math.round(v.ad_min * 60) });
});
app.post('/api/ad/complete', need, (req, res) => {
  const v = db.prepare('select * from videos where id=?').get(+req.body.videoId);
  if (!v) return res.status(404).json({ error: 'ভিডিও নেই' });
  db.prepare('insert or ignore into ads(uid,vid,done) values(?,?,0)').run(req.user.id, v.id);
  const a = db.prepare('select * from ads where uid=? and vid=?').get(req.user.id, v.id);
  if (ADSGRAM_BLOCK) {
    if (!req.user.tgid || !db.prepare('update credits set n=n-1 where tgid=? and n>0').run(req.user.tgid).changes)
      return res.status(400).json({ error: 'অ্যাড যাচাই হয়নি' });
  } else {
    if (!a.pending) return res.status(400).json({ error: 'অ্যাড শুরু হয়নি' });
    const el = Date.now() - a.pending;
    if (el < v.ad_min * 60e3 - 500) return res.status(400).json({ error: 'সময় শেষ হয়নি' });
    if (el > 30 * 60e3) return res.status(400).json({ error: 'সময় পেরিয়ে গেছে, আবার শুরু করুন' });
  }
  let done = a.done + 1, unlocked = false;
  if (done >= v.ad_count) {
    db.prepare('insert into unlocks values(?,?,?) on conflict(uid,vid) do update set until=excluded.until').run(req.user.id, v.id, Date.now() + DAY);
    done = 0; unlocked = true;
  }
  db.prepare('update ads set done=?, pending=null where uid=? and vid=?').run(done, req.user.id, v.id);
  res.json({ done, unlocked });
});

// ---- protected streaming (server-side 24h check, supports seeking) ----
app.get('/api/stream/:id', (req, res) => {
  const vid = +req.params.id; let uid = req.user && req.user.id;
  if (!uid && req.query.t) {
    const [u, v, e, sg] = String(req.query.t).split('.');
    if (+v === vid && +e > Date.now() && sg === sign(u + '.' + v + '.' + e)) uid = +u;
  }
  if (!uid) return res.status(401).json({ error: 'লগইন করুন' });
  const v = db.prepare('select * from videos where id=?').get(vid);
  const u = v && db.prepare('select until from unlocks where uid=? and vid=?').get(uid, vid);
  if (!u || u.until <= Date.now()) return res.status(403).json({ error: 'লক করা আছে' });
  res.setHeader('Cache-Control', 'private, no-store');
  res.sendFile(path.join(DATA, 'videos', v.file));
});
app.use('/thumbs', express.static(path.join(DATA, 'thumbs'), { maxAge: '7d' }));

// ---- admin ----
const ext = f => path.extname(f).toLowerCase().replace(/[^.a-z0-9]/g, '');
const up = multer({
  storage: multer.diskStorage({
    destination: (r, f, cb) => cb(null, path.join(DATA, f.fieldname === 'thumb' ? 'thumbs' : 'videos')),
    filename: (r, f, cb) => cb(null, crypto.randomBytes(16).toString('hex') + ext(f.originalname))
  }),
  limits: { fileSize: 1024 * 1024 * 1024 },
  fileFilter: (r, f, cb) => cb(null, f.fieldname === 'thumb' ? /^image\//.test(f.mimetype) : /^video\//.test(f.mimetype))
}).fields([{ name: 'thumb', maxCount: 1 }, { name: 'video', maxCount: 1 }]);

app.post('/api/admin/videos', needAdmin, (req, res) => {
  up(req, res, err => {
    if (err) return res.status(400).json({ error: err.message });
    const b = req.body, f = req.files || {};
    const n = parseInt(b.adCount), m = parseFloat(b.adMin);
    if (!b.title || !f.thumb || !f.video || !(ADSGRAM_BLOCK ? !b.adLink || /^https:\/\//.test(b.adLink) : /^https:\/\//.test(b.adLink || '')) || !(n > 0) || !(m > 0)) {
      for (const k of ['thumb', 'video']) (f[k] || []).forEach(x => fs.unlink(x.path, () => {}));
      return res.status(400).json({ error: 'সব ঘর ঠিকভাবে দিন (ছবি, ভিডিও, https লিংক)' });
    }
    db.prepare('insert into videos(title,thumb,file,ad_link,ad_count,ad_min,created) values(?,?,?,?,?,?,?)')
      .run(b.title.trim(), f.thumb[0].filename, f.video[0].filename, b.adLink || '', n, m, Date.now());
    res.json({ ok: 1 });
  });
});
app.get('/api/admin/videos', needAdmin, (req, res) =>
  res.json(db.prepare('select id,title,thumb,ad_link adLink,ad_count adCount,ad_min adMin from videos order by id desc').all()));
app.delete('/api/admin/videos/:id', needAdmin, (req, res) => {
  const v = db.prepare('select * from videos where id=?').get(+req.params.id);
  if (v) {
    fs.unlink(path.join(DATA, 'videos', v.file), () => {}); fs.unlink(path.join(DATA, 'thumbs', v.thumb), () => {});
    for (const t of ['videos', 'unlocks', 'ads']) db.prepare(`delete from ${t} where ${t === 'videos' ? 'id' : 'vid'}=?`).run(v.id);
  }
  res.json({ ok: 1 });
});

for (const f of ['index.html', 'admin.html', 'style.css']) app.get(f === 'index.html' ? ['/', '/index.html'] : '/' + f, (req, res) => res.sendFile(path.join(__dirname, f)));
app.listen(PORT, () => console.log('Running on port ' + PORT));
