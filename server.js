const express = require('express'), { createClient } = require('@libsql/client');
const crypto = require('crypto'), path = require('path'), fs = require('fs');

const PORT = process.env.PORT || 3000, PROD = process.env.NODE_ENV === 'production', DAY = 864e5;
const BOT = process.env.BOT_TOKEN || '';
const ADMIN_TG = String(process.env.ADMIN_TG_ID || '').trim();
const PUBLIC_URL = (process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || '').replace(/\/$/, '');
const ADSGRAM_BLOCK = process.env.ADSGRAM_BLOCK_ID || '', ADSGRAM_SECRET = process.env.ADSGRAM_SECRET || '';
const HOOK = crypto.createHash('sha256').update('hook' + BOT).digest('hex').slice(0, 32);
let BOT_NAME = '';

fs.mkdirSync(path.join(__dirname, 'data'), { recursive: true });
const db = createClient({
  url: process.env.TURSO_DATABASE_URL || 'file:' + path.join(__dirname, 'data', 'app.db'),
  authToken: process.env.TURSO_AUTH_TOKEN
});
const run = (sql, args = []) => db.execute({ sql, args });
const q = async (sql, args = []) => (await run(sql, args)).rows;
const q1 = async (sql, args = []) => (await q(sql, args))[0];
const A = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(e => {
  console.error(e); if (!res.headersSent) res.status(500).json({ error: 'সার্ভার ত্রুটি' });
});

const SCHEMA = `
create table if not exists users(id integer primary key autoincrement, name text unique, hash text, salt text, admin integer default 0, tgid integer unique);
create table if not exists sessions(token text primary key, uid integer, exp integer);
create table if not exists videos(id integer primary key autoincrement, title text, thumb text, file_id text, kind text, ad_link text, ad_count integer, ad_min real, created integer);
create table if not exists pending(id integer primary key autoincrement, file_id text unique, name text, size integer, duration integer, kind text, created integer, used integer default 0);
create table if not exists unlocks(uid integer, vid integer, until integer, primary key(uid, vid));
create table if not exists ads(uid integer, vid integer, done integer default 0, pending integer, primary key(uid, vid));
create table if not exists credits(tgid integer primary key, n integer default 0);
create table if not exists sent(tgid integer, vid integer, msg_id integer, until integer, primary key(tgid, vid));
`;

async function tg(method, body = {}) {
  try {
    const r = await fetch(`https://api.telegram.org/bot${BOT}/${method}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    return await r.json();
  } catch (e) { return { ok: false, error_code: 0, description: String(e) }; }
}

// ---- auth ----
const hash = (p, s) => crypto.scryptSync(p, s, 64).toString('hex');
async function addUser(name, pass, admin = 0) {
  const salt = crypto.randomBytes(16).toString('hex');
  await run('insert into users(name,hash,salt,admin) values(?,?,?,?)', [name, hash(pass, salt), salt, admin]);
}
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
async function tgLogin(u) {
  let r = await q1('select * from users where tgid=?', [u.id]);
  if (!r) {
    await run('insert or ignore into users(name,hash,salt,admin,tgid) values(?,?,?,0,?)', ['tg_' + u.id, crypto.randomBytes(16).toString('hex'), 'x', u.id]);
    r = await q1('select * from users where tgid=?', [u.id]);
  }
  return { id: r.id, name: r.name, admin: !!r.admin, tgid: u.id };
}
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim().split('=')).filter(x => x[0]));

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '1mb' }));
app.use(A(async (req, res, next) => {
  const t = tgUser(req.headers['x-init-data']);
  if (t) { req.user = await tgLogin(t); return next(); }
  const sid = cookies(req).sid;
  const s = sid && await q1('select s.uid, u.name, u.admin, u.tgid from sessions s join users u on u.id=s.uid where s.token=? and s.exp>?', [sid, Date.now()]);
  req.user = s ? { id: s.uid, name: s.name, admin: !!s.admin, tgid: s.tgid } : null;
  next();
}));
const need = (req, res, next) => req.user ? next() : res.status(401).json({ error: 'লগইন করুন' });
const needAdmin = (req, res, next) => req.user && req.user.admin ? next() : res.status(403).json({ error: 'শুধু অ্যাডমিন' });

const tries = new Map();
const limited = ip => { const now = Date.now(), a = (tries.get(ip) || []).filter(t => now - t < 15 * 60e3); a.push(now); tries.set(ip, a); return a.length > 20; };
app.post('/api/login', A(async (req, res) => {
  if (limited(req.ip)) return res.status(429).json({ error: 'অনেক চেষ্টা, পরে আবার করুন' });
  const { name, pass } = req.body || {};
  const u = await q1('select * from users where name=?', [String(name || '')]);
  const calc = u && hash(String(pass || ''), u.salt);
  if (!u || calc.length !== u.hash.length || !crypto.timingSafeEqual(Buffer.from(calc), Buffer.from(u.hash))) return res.status(400).json({ error: 'নাম বা পাসওয়ার্ড ভুল' });
  const token = crypto.randomBytes(32).toString('hex');
  await run('insert into sessions values(?,?,?)', [token, u.id, Date.now() + 30 * DAY]);
  res.setHeader('Set-Cookie', `sid=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${30 * 86400}${PROD ? '; Secure' : ''}`);
  res.json({ ok: 1 });
}));
app.post('/api/logout', A(async (req, res) => {
  const t = cookies(req).sid; if (t) await run('delete from sessions where token=?', [t]);
  res.setHeader('Set-Cookie', 'sid=; Path=/; Max-Age=0'); res.json({ ok: 1 });
}));
app.get('/api/me', (req, res) => res.json({ user: req.user }));
app.get('/api/config', (req, res) => res.json({ adsgram: ADSGRAM_BLOCK || null, bot: BOT_NAME }));

// ---- Telegram webhook: bot receives admin's videos + /start ----
app.post('/tg/:h', (req, res) => {
  if (req.params.h !== HOOK || req.headers['x-telegram-bot-api-secret-token'] !== HOOK) return res.sendStatus(403);
  res.sendStatus(200);
  handleUpdate(req.body).catch(e => console.error('update', e));
});
async function handleUpdate(u) {
  const m = u && u.message; if (!m || !m.from) return;
  const chat = m.chat.id, uid = String(m.from.id), text = m.text || '';
  const doc = m.document && /^video\//.test(m.document.mime_type || '') ? m.document : null;
  const media = m.video || doc;
  if (media && uid === ADMIN_TG) {
    const kind = m.video ? 'video' : 'document';
    const r = await run('insert or ignore into pending(file_id,name,size,duration,kind,created) values(?,?,?,?,?,?)',
      [media.file_id, media.file_name || m.caption || '', media.file_size || 0, media.duration || 0, kind, Date.now()]);
    await tg('sendMessage', { chat_id: chat, text: r.rowsAffected ? '✅ ভিডিও পেয়েছি। এখন অ্যাডমিন প্যানেলে গিয়ে টাইটেল, থাম্বনেইল ও অ্যাড সংখ্যা দিয়ে প্রকাশ করুন।' : 'এই ভিডিও আগেই পাওয়া গেছে।' });
  } else if (media) {
    await tg('sendMessage', { chat_id: chat, text: 'ভিডিও আপলোড শুধু অ্যাডমিন করতে পারে। আপনার Telegram ID: ' + uid });
  } else if (text.startsWith('/myid')) {
    await tg('sendMessage', { chat_id: chat, text: 'আপনার Telegram ID: ' + uid });
  } else if (text.startsWith('/start')) {
    await tg('sendMessage', { chat_id: chat, text: '🎬 ভিডিও দেখতে নিচের বাটন চাপুন', reply_markup: PUBLIC_URL ? { inline_keyboard: [[{ text: 'অ্যাপ খুলুন', web_app: { url: PUBLIC_URL } }]] } : undefined });
  }
}

// ---- Adsgram reward callback ----
app.get('/api/adsgram', A(async (req, res) => {
  const a = Buffer.from(String(req.query.secret || '')), b = Buffer.from(ADSGRAM_SECRET);
  if (!ADSGRAM_SECRET || a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(403).end();
  const id = parseInt(req.query.userid); if (!id) return res.status(400).end();
  await run('insert into credits(tgid,n) values(?,1) on conflict(tgid) do update set n=n+1', [id]);
  res.json({ ok: 1 });
}));

// ---- user ----
app.get('/api/thumb/:id', A(async (req, res) => {
  const v = await q1('select thumb from videos where id=?', [+req.params.id]);
  if (!v) return res.sendStatus(404);
  res.set('Cache-Control', 'public, max-age=604800').type('jpeg').send(Buffer.from(v.thumb, 'base64'));
}));
app.get('/api/videos', need, A(async (req, res) => {
  const now = Date.now(), uid = req.user.id, tgid = req.user.tgid || 0;
  const [vs, us, as, ss] = await Promise.all([
    q('select id,title,ad_count,ad_min from videos order by id desc'),
    q('select vid,until from unlocks where uid=?', [uid]),
    q('select vid,done from ads where uid=?', [uid]),
    q('select vid from sent where tgid=?', [tgid])]);
  const U = new Map(us.map(r => [r.vid, r.until])), D = new Map(as.map(r => [r.vid, r.done])), S = new Set(ss.map(r => r.vid));
  res.json(vs.map(v => ({
    id: v.id, title: v.title, thumb: '/api/thumb/' + v.id, adCount: v.ad_count, adMin: v.ad_min,
    done: D.get(v.id) || 0, remaining: U.get(v.id) > now ? U.get(v.id) - now : 0, sent: S.has(v.id)
  })));
}));
app.post('/api/ad/start', need, A(async (req, res) => {
  const v = await q1('select * from videos where id=?', [+req.body.videoId]);
  if (!v) return res.status(404).json({ error: 'ভিডিও নেই' });
  await run('insert into ads(uid,vid,done,pending) values(?,?,0,?) on conflict(uid,vid) do update set pending=excluded.pending', [req.user.id, v.id, Date.now()]);
  res.json({ adLink: v.ad_link, seconds: Math.round(v.ad_min * 60) });
}));
app.post('/api/ad/complete', need, A(async (req, res) => {
  const v = await q1('select * from videos where id=?', [+req.body.videoId]);
  if (!v) return res.status(404).json({ error: 'ভিডিও নেই' });
  await run('insert or ignore into ads(uid,vid,done) values(?,?,0)', [req.user.id, v.id]);
  const a = await q1('select * from ads where uid=? and vid=?', [req.user.id, v.id]);
  if (ADSGRAM_BLOCK) {
    const c = req.user.tgid ? await run('update credits set n=n-1 where tgid=? and n>0', [req.user.tgid]) : null;
    if (!c || !c.rowsAffected) return res.status(400).json({ error: 'অ্যাড যাচাই হয়নি' });
  } else {
    if (!a.pending) return res.status(400).json({ error: 'অ্যাড শুরু হয়নি' });
    const el = Date.now() - a.pending;
    if (el < v.ad_min * 60e3 - 500) return res.status(400).json({ error: 'সময় শেষ হয়নি' });
    if (el > 30 * 60e3) return res.status(400).json({ error: 'সময় পেরিয়ে গেছে, আবার শুরু করুন' });
  }
  let done = a.done + 1, unlocked = false;
  if (done >= v.ad_count) {
    await run('insert into unlocks values(?,?,?) on conflict(uid,vid) do update set until=excluded.until', [req.user.id, v.id, Date.now() + DAY]);
    done = 0; unlocked = true;
  }
  await run('update ads set done=?, pending=null where uid=? and vid=?', [done, req.user.id, v.id]);
  res.json({ done, unlocked });
}));

// Unlocked -> bot sends the video into the user's chat (no forwarding/saving), deleted when unlock ends
app.post('/api/watch', need, A(async (req, res) => {
  if (!req.user.tgid) return res.status(400).json({ error: 'শুধু Telegram মিনি অ্যাপ থেকে দেখা যায়' });
  const vid = +req.body.videoId;
  const v = await q1('select * from videos where id=?', [vid]);
  const u = v && await q1('select until from unlocks where uid=? and vid=?', [req.user.id, vid]);
  if (!u || u.until <= Date.now()) return res.status(403).json({ error: 'লক করা আছে' });
  if (await q1('select 1 as x from sent where tgid=? and vid=?', [req.user.tgid, vid])) return res.json({ already: true });
  const doc = v.kind === 'document';
  const r = await tg(doc ? 'sendDocument' : 'sendVideo', { chat_id: req.user.tgid, [doc ? 'document' : 'video']: v.file_id, caption: v.title, protect_content: true, supports_streaming: true });
  if (!r.ok) {
    console.error('send fail', r.error_code, r.description);
    return res.status(r.error_code === 403 ? 409 : 502).json({ error: r.error_code === 403 ? 'আগে বটে /start চাপুন' : 'ভিডিও পাঠানো যায়নি, আবার চেষ্টা করুন', code: r.error_code === 403 ? 'need_start' : 'send_failed' });
  }
  await run('insert or replace into sent values(?,?,?,?)', [req.user.tgid, vid, r.result.message_id, u.until]);
  res.json({ sent: true });
}));
async function cleanup() {
  if (!BOT) return;
  for (const r of await q('select * from sent where until<=?', [Date.now()])) {
    await tg('deleteMessage', { chat_id: r.tgid, message_id: r.msg_id });
    await run('delete from sent where tgid=? and vid=?', [r.tgid, r.vid]);
  }
}

// ---- admin ----
app.get('/api/admin/pending', needAdmin, A(async (req, res) =>
  res.json(await q('select id,name,size,duration,kind from pending where used=0 order by id desc'))));
app.get('/api/admin/videos', needAdmin, A(async (req, res) =>
  res.json(await q('select id,title,ad_link as adLink,ad_count as adCount,ad_min as adMin from videos order by id desc'))));
app.post('/api/admin/videos', needAdmin, A(async (req, res) => {
  const b = req.body || {}, n = parseInt(b.adCount), m = parseFloat(b.adMin);
  const p = await q1('select * from pending where id=? and used=0', [+b.pendingId]);
  const thumbOk = typeof b.thumb === 'string' && /^data:image\/jpeg;base64,/.test(b.thumb) && b.thumb.length < 500000;
  const linkOk = ADSGRAM_BLOCK ? (!b.adLink || /^https:\/\//.test(b.adLink)) : /^https:\/\//.test(b.adLink || '');
  if (!p || !String(b.title || '').trim() || !thumbOk || !linkOk || !(n > 0) || !(m > 0)) return res.status(400).json({ error: 'সব ঘর ঠিকভাবে দিন (ভিডিও, টাইটেল, ছবি, অ্যাড সংখ্যা, মিনিট)' });
  await db.batch([
    { sql: 'insert into videos(title,thumb,file_id,kind,ad_link,ad_count,ad_min,created) values(?,?,?,?,?,?,?,?)', args: [String(b.title).trim(), b.thumb.split(',')[1], p.file_id, p.kind, b.adLink || '', n, m, Date.now()] },
    { sql: 'update pending set used=1 where id=?', args: [p.id] }], 'write');
  res.json({ ok: 1 });
}));
app.delete('/api/admin/videos/:id', needAdmin, A(async (req, res) => {
  const id = +req.params.id;
  for (const r of await q('select * from sent where vid=?', [id])) await tg('deleteMessage', { chat_id: r.tgid, message_id: r.msg_id });
  await db.batch([
    { sql: 'delete from sent where vid=?', args: [id] }, { sql: 'delete from unlocks where vid=?', args: [id] },
    { sql: 'delete from ads where vid=?', args: [id] }, { sql: 'delete from videos where id=?', args: [id] }], 'write');
  res.json({ ok: 1 });
}));

for (const f of ['index.html', 'admin.html', 'style.css'])
  app.get(f === 'index.html' ? ['/', '/index.html'] : '/' + f, (req, res) => res.sendFile(path.join(__dirname, f)));

(async () => {
  await db.executeMultiple(SCHEMA);
  const { ADMIN_USER, ADMIN_PASS } = process.env;
  if (ADMIN_USER && ADMIN_PASS && !(await q1('select 1 as x from users where name=?', [ADMIN_USER]))) {
    await addUser(ADMIN_USER, ADMIN_PASS, 1); console.log('Admin created:', ADMIN_USER);
  }
  app.listen(PORT, () => console.log('Running on port ' + PORT));
  if (BOT) {
    const me = await tg('getMe'); BOT_NAME = me.ok ? me.result.username : '';
    if (PUBLIC_URL) console.log('webhook set:', (await tg('setWebhook', { url: `${PUBLIC_URL}/tg/${HOOK}`, secret_token: HOOK, allowed_updates: ['message'] })).ok);
    else console.log('PUBLIC_URL/RENDER_EXTERNAL_URL missing: webhook not set');
  }
  cleanup().catch(() => {});
  setInterval(() => cleanup().catch(() => {}), 5 * 60e3);
})().catch(e => { console.error(e); process.exit(1); });
