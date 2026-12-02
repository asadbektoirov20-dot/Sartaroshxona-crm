// ============================================================
//  SARTAROSHXONA TOP — platforma (BACKEND)
//  Egasi (admin) alohida login/parol bilan kiradi: sartaroshxonalar, tariflar va to'lovlarni boshqaradi.
//  Ishga tushirish:  node server.js     (Node 18+, o'rnatish shart emas)
//  Egasi (admin) paroli: ADMIN_USER=... ADMIN_PASS=... node server.js
//  Parol berilmasa, birinchi ishga tushishda tasodifiy parol konsolda ko'rsatiladi.
//
//  Xavfsizlik:
//   - Parollar scrypt + tuz bilan xeshlanadi, hech qachon ochiq saqlanmaydi va
//     hech qaysi API ularni qaytarmaydi (admin ham ko'ra olmaydi, faqat yangilaydi).
//   - Imzolangan (HMAC) token, 8 soat amal qiladi; rol va ID serverda tekshiriladi.
//   - Login: IP bo'yicha urinishlar cheklangan (5 xato = 10 daqiqa blok).
//   - Bron qilishga tezlik cheklovi, kirish ma'lumotlari qat'iy tekshiriladi.
//   - Xavfsizlik sarlavhalari (CSP, nosniff, frame-deny), so'rov hajmi 10KB.
// ============================================================
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const PORT = process.env.PORT || 3000;
const DB_FILE = path.join(__dirname, 'data.json');

// ---------- Ma'lumotlar bazasi (JSON fayl) ----------
let db;
const save = () => { fs.writeFileSync(DB_FILE + '.tmp', JSON.stringify(db)); fs.renameSync(DB_FILE + '.tmp', DB_FILE); try { fs.chmodSync(DB_FILE, 0o600); } catch {} };
const hashPw = (pw, salt = crypto.randomBytes(16).toString('hex')) => ({ salt, hash: crypto.scryptSync(pw, salt, 64).toString('hex') });
const checkPw = (pw, rec) => {
  const a = Buffer.from(crypto.scryptSync(pw, rec.salt, 64).toString('hex'));
  return crypto.timingSafeEqual(a, Buffer.from(rec.hash));
};
const DUMMY = hashPw('dummy-password');
try { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch { db = { secret: crypto.randomBytes(32).toString('hex'), admin: null, shops: [], bookings: [] }; }
if (!db.admin) {
  const u = process.env.ADMIN_USER || 'admin';
  let p = process.env.ADMIN_PASS;
  if (!p) { p = crypto.randomBytes(9).toString('base64url'); console.log(`\n  EGASI (ADMIN) KIRISH MA'LUMOTI — bir marta ko'rsatiladi:\n  login: ${u}\n  parol: ${p}\n`); }
  db.admin = { username: u, ...hashPw(p) }; save();
}

// ---------- Tariflar ----------
const DAY = 864e5;
if (!db.plans) db.plans = [
  { id: 'start', name: "Boshlang'ich", price: 0, days: 30, maxBookings: 30, top: false },
  { id: 'standart', name: 'Standart', price: 99000, days: 30, maxBookings: 150, top: false },
  { id: 'premium', name: 'Premium', price: 199000, days: 30, maxBookings: 0, top: true }];
db.shops.forEach(s => { if (!s.planId) { s.planId = 'start'; s.until = Date.now() + 30 * DAY; s.blocked = false; } });
save();
const planOf = s => db.plans.find(p => p.id === s.planId) || db.plans[0];
const active = s => !s.blocked && s.until > Date.now();
const monthCount = s => { const m = new Date().toISOString().slice(0, 7); return db.bookings.filter(b => b.shopId === s.id && b.status !== 'cancelled' && new Date(b.created).toISOString().slice(0, 7) === m).length; };

// ---------- Token ----------
const b64 = o => Buffer.from(o).toString('base64url');
const sign = s => crypto.createHmac('sha256', db.secret).update(s).digest('base64url');
const makeToken = (role, id) => { const p = b64(JSON.stringify({ r: role, id, exp: Date.now() + 8 * 3600e3 })); return p + '.' + sign(p); };
function readToken(req) {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || ''); if (!m) return null;
  const [p, s] = m[1].split('.'); if (!p || !s) return null;
  const good = sign(p); if (s.length !== good.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(good))) return null;
  try { const d = JSON.parse(Buffer.from(p, 'base64url')); return d.exp > Date.now() ? d : null; } catch { return null; }
}

// ---------- Cheklovlar ----------
const fails = new Map(), hits = new Map();
const ipOf = req => req.socket.remoteAddress || 'x';
function limited(map, ip, max, windowMs) {
  const now = Date.now(); const r = (map.get(ip) || []).filter(t => now - t < windowMs);
  map.set(ip, r); return r.length >= max;
}
const push = (map, ip) => map.get(ip).push(Date.now());

// ---------- Yordamchilar ----------
const SLOTS = []; for (let h = 9; h < 20; h++) for (const m of ['00', '30']) SLOTS.push(`${String(h).padStart(2, '0')}:${m}`);
const DEFAULT_SERVICES = [{ name: 'Soch olish', price: 50000 }, { name: 'Soqol olish', price: 30000 }, { name: 'Soch + soqol', price: 75000 }];
const pubShop = s => ({ top: planOf(s).top, id: s.id, name: s.name, address: s.address, phone: s.phone, lat: s.lat, lng: s.lng, services: s.services });
const clean = (v, n) => String(v ?? '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, n);
const today = () => new Date().toISOString().slice(0, 10);
const send = (res, code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(obj)); };
const body = req => new Promise((ok, no) => {
  let d = ''; req.on('data', c => { d += c; if (d.length > 10240) { no(new Error('big')); req.destroy(); } });
  req.on('end', () => { try { ok(d ? JSON.parse(d) : {}); } catch { no(new Error('json')); } });
});

// ---------- Marshrutlar ----------
async function api(req, res, url) {
  const m = req.method, p = url.pathname, ip = ipOf(req);
  const auth = readToken(req);

  // --- Ommaviy ---
  if (m === 'GET' && p === '/api/shops') return send(res, 200, db.shops.filter(active).map(pubShop));
  let r;
  if (m === 'GET' && (r = /^\/api\/shops\/(\w+)\/slots$/.exec(p))) {
    const date = url.searchParams.get('date') || '';
    const taken = db.bookings.filter(b => b.shopId === r[1] && b.date === date && b.status !== 'cancelled').map(b => b.time);
    return send(res, 200, { slots: SLOTS, taken });
  }
  if (m === 'POST' && p === '/api/bookings') {
    if (limited(hits, ip, 10, 3600e3)) return send(res, 429, { error: "Juda ko'p urinish. Keyinroq qayta urinib ko'ring." });
    const b = await body(req); const shop = db.shops.find(s => s.id === b.shopId);
    const name = clean(b.name, 50), phone = clean(b.phone, 20), date = clean(b.date, 10), time = clean(b.time, 5);
    const svc = shop && shop.services.find(s => s.name === b.service);
    if (!shop || !svc) return send(res, 400, { error: "Sartaroshxona yoki xizmat noto'g'ri." });
    if (!active(shop)) return send(res, 400, { error: 'Bu sartaroshxona hozir buyurtma qabul qilmayapti.' });
    const pl = planOf(shop); if (pl.maxBookings > 0 && monthCount(shop) >= pl.maxBookings) return send(res, 409, { error: "Bu sartaroshxonaning shu oylik buyurtma limiti tugagan." });
    if (name.length < 2) return send(res, 400, { error: 'Ismingizni kiriting.' });
    if (!/^\+?[0-9 ()-]{7,20}$/.test(phone)) return send(res, 400, { error: "Telefon raqami noto'g'ri." });
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || date < today() || date > new Date(Date.now() + 30 * 864e5).toISOString().slice(0, 10)) return send(res, 400, { error: "Sana noto'g'ri (30 kun ichida)." });
    if (!SLOTS.includes(time)) return send(res, 400, { error: "Vaqt noto'g'ri." });
    if (db.bookings.some(x => x.shopId === shop.id && x.date === date && x.time === time && x.status !== 'cancelled')) return send(res, 409, { error: 'Bu vaqt band. Boshqa vaqt tanlang.' });
    push(hits, ip);
    const bk = { id: crypto.randomBytes(6).toString('hex'), shopId: shop.id, name, phone, service: svc.name, price: svc.price, date, time, status: 'new', created: Date.now() };
    db.bookings.push(bk); save(); return send(res, 201, { ok: true, id: bk.id });
  }
  if (m === 'POST' && p === '/api/login') {
    if (limited(fails, ip, 5, 600e3)) return send(res, 429, { error: "Ko'p xato urinish. 10 daqiqadan so'ng urinib ko'ring." });
    const b = await body(req); const u = clean(b.username, 40).toLowerCase(), pw = String(b.password || '').slice(0, 100), want = b.role;
    let acct = null, role = null;
    if (db.admin.username.toLowerCase() === u) { acct = db.admin; role = 'admin'; }
    else { const s = db.shops.find(s => s.username === u); if (s) { acct = s; role = 'shop'; } }
    if (want && want !== role) acct = null; // egasi va sartaroshxona kirishi alohida
    const ok = checkPw(pw, acct || DUMMY) && acct; // doim xesh hisoblanadi (vaqt orqali aniqlashga qarshi)
    if (!ok) { push(fails, ip); return send(res, 401, { error: "Login yoki parol noto'g'ri." }); }
    fails.delete(ip);
    if (role === 'shop' && acct.blocked) return send(res, 403, { error: "Hisobingiz to'xtatilgan. Egasi bilan bog'laning." });
    return send(res, 200, { token: makeToken(role, role === 'admin' ? 'admin' : acct.id), role, name: role === 'admin' ? 'Egasi' : acct.name });
  }

  // --- Admin (faqat egasi) ---
  if (p.startsWith('/api/admin/')) {
    if (!auth || auth.r !== 'admin') return send(res, 403, { error: 'Ruxsat yo\'q.' });
    if (m === 'GET' && p === '/api/admin/shops')
      return send(res, 200, db.shops.map(s => ({ ...pubShop(s), username: s.username, planId: s.planId, planName: planOf(s).name, until: s.until, blocked: !!s.blocked, active: active(s), bookings: db.bookings.filter(b => b.shopId === s.id).length })));
    if (m === 'POST' && p === '/api/admin/shops') {
      const b = await body(req); const username = clean(b.username, 30).toLowerCase(), pw = String(b.password || '');
      const name = clean(b.name, 60), lat = Number(b.lat), lng = Number(b.lng);
      if (name.length < 2 || !/^[a-z0-9_.-]{3,30}$/.test(username)) return send(res, 400, { error: "Nom yoki login noto'g'ri (login: lotin harf/raqam, 3+ belgi)." });
      if (pw.length < 8) return send(res, 400, { error: "Parol kamida 8 belgi bo'lsin." });
      if (!(lat >= -90 && lat <= 90 && lng >= -180 && lng <= 180)) return send(res, 400, { error: "Koordinata noto'g'ri." });
      if (username === db.admin.username.toLowerCase() || db.shops.some(s => s.username === username)) return send(res, 409, { error: 'Bu login band.' });
      const s = { id: crypto.randomBytes(5).toString('hex'), name, address: clean(b.address, 120), phone: clean(b.phone, 20), lat, lng, services: DEFAULT_SERVICES, username, planId: (db.plans.find(p => p.id === b.planId) || db.plans[0]).id, until: Date.now() + ((db.plans.find(p => p.id === b.planId) || db.plans[0]).days) * DAY, blocked: false, ...hashPw(pw) };
      db.shops.push(s); save(); return send(res, 201, { ok: true });
    }
    if (m === 'POST' && (r = /^\/api\/admin\/shops\/(\w+)\/password$/.exec(p))) {
      const b = await body(req); const s = db.shops.find(s => s.id === r[1]); const pw = String(b.password || '');
      if (!s) return send(res, 404, { error: 'Topilmadi.' });
      if (pw.length < 8) return send(res, 400, { error: "Parol kamida 8 belgi bo'lsin." });
      Object.assign(s, hashPw(pw)); save(); return send(res, 200, { ok: true });
    }
    if (m === 'GET' && p === '/api/admin/plans') return send(res, 200, db.plans);
    if (m === 'POST' && p === '/api/admin/plans') {
      const b = await body(req); const name = clean(b.name, 30), price = Number(b.price), days = Number(b.days), mx = Number(b.maxBookings);
      if (name.length < 2 || !(price >= 0) || !(days >= 1 && days <= 3650) || !(mx >= 0)) return send(res, 400, { error: "Tarif ma'lumoti noto'g'ri." });
      db.plans.push({ id: crypto.randomBytes(4).toString('hex'), name, price: Math.round(price), days: Math.round(days), maxBookings: Math.round(mx), top: !!b.top }); save(); return send(res, 201, { ok: true });
    }
    if (m === 'DELETE' && (r = /^\/api\/admin\/plans\/(\w+)$/.exec(p))) {
      if (db.shops.some(s => s.planId === r[1])) return send(res, 409, { error: "Bu tarifda sartaroshxonalar bor. Avval ularni boshqa tarifga o'tkazing." });
      if (db.plans.length <= 1) return send(res, 409, { error: "Kamida bitta tarif qolishi kerak." });
      db.plans = db.plans.filter(x => x.id !== r[1]); save(); return send(res, 200, { ok: true });
    }
    if (m === 'POST' && (r = /^\/api\/admin\/shops\/(\w+)\/plan$/.exec(p))) {
      const b = await body(req); const s = db.shops.find(s => s.id === r[1]), pl = db.plans.find(x => x.id === b.planId);
      if (!s || !pl) return send(res, 404, { error: 'Topilmadi.' });
      const days = b.days ? Number(b.days) : pl.days; if (!(days >= 1 && days <= 3650)) return send(res, 400, { error: "Kunlar soni noto'g'ri." });
      const from = (s.planId === pl.id && s.until > Date.now()) ? s.until : Date.now(); // xuddi shu tarif — muddat ustiga qo'shiladi
      s.planId = pl.id; s.until = from + Math.round(days) * DAY; save(); return send(res, 200, { ok: true });
    }
    if (m === 'POST' && (r = /^\/api\/admin\/shops\/(\w+)\/block$/.exec(p))) {
      const b = await body(req); const s = db.shops.find(s => s.id === r[1]); if (!s) return send(res, 404, { error: 'Topilmadi.' });
      s.blocked = !!b.blocked; save(); return send(res, 200, { ok: true });
    }
    if (m === 'POST' && p === '/api/admin/password') {
      if (limited(fails, ip, 5, 600e3)) return send(res, 429, { error: "Ko'p xato urinish. Keyinroq urinib ko'ring." });
      const b = await body(req); const nw = String(b.new || '');
      if (!checkPw(String(b.old || '').slice(0, 100), db.admin)) { push(fails, ip); return send(res, 401, { error: "Joriy parol noto'g'ri." }); }
      if (nw.length < 10) return send(res, 400, { error: "Yangi parol kamida 10 belgi bo'lsin." });
      Object.assign(db.admin, hashPw(nw)); db.secret = crypto.randomBytes(32).toString('hex'); save(); // barcha eski tokenlar bekor
      return send(res, 200, { ok: true });
    }
    if (m === 'DELETE' && (r = /^\/api\/admin\/shops\/(\w+)$/.exec(p))) {
      db.shops = db.shops.filter(s => s.id !== r[1]); db.bookings = db.bookings.filter(b => b.shopId !== r[1]); save(); return send(res, 200, { ok: true });
    }
  }

  // --- Sartaroshxona (faqat o'z buyurtmalari) ---
  if (p.startsWith('/api/shop/')) {
    if (!auth || auth.r !== 'shop' || !db.shops.some(s => s.id === auth.id)) return send(res, 403, { error: 'Ruxsat yo\'q.' });
    if (m === 'GET' && p === '/api/shop/me') {
      const s = db.shops.find(s => s.id === auth.id), pl = planOf(s);
      return send(res, 200, { plan: pl.name, until: s.until, active: active(s), max: pl.maxBookings, used: monthCount(s), top: pl.top });
    }
    if (m === 'GET' && p === '/api/shop/bookings')
      return send(res, 200, db.bookings.filter(b => b.shopId === auth.id && b.date >= today()).sort((a, b) => (a.date + a.time).localeCompare(b.date + b.time)));
    if (m === 'PATCH' && (r = /^\/api\/shop\/bookings\/(\w+)$/.exec(p))) {
      const b = await body(req); const bk = db.bookings.find(x => x.id === r[1] && x.shopId === auth.id);
      if (!bk || !['new', 'accepted', 'done', 'cancelled'].includes(b.status)) return send(res, 400, { error: "So'rov noto'g'ri." });
      bk.status = b.status; save(); return send(res, 200, { ok: true });
    }
  }
  send(res, 404, { error: 'Topilmadi.' });
}

// ---------- Server ----------
const HEAD = {
  'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
};
http.createServer(async (req, res) => {
  for (const k in HEAD) res.setHeader(k, HEAD[k]);
  const url = new URL(req.url, 'http://x');
  try {
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (url.pathname === '/' || url.pathname === '/index.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(fs.readFileSync(path.join(__dirname, 'index.html')));
    }
    send(res, 404, { error: 'Topilmadi.' });
  } catch (e) { send(res, e.message === 'big' ? 413 : 400, { error: "So'rov noto'g'ri." }); }
}).listen(PORT, () => console.log(`Sartaroshxona Top ishga tushdi: http://localhost:${PORT}`));
