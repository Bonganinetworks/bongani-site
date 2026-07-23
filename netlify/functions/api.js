/**
 * ============================================================================
 *  Bongani Corporate Industries — API (single Netlify Function)
 * ============================================================================
 *
 *  This one function is the entire backend. shop.html and admin.html call it
 *  through the "/api/*" redirect in netlify.toml (rewritten to
 *  "/.netlify/functions/api/*"). Storage is Netlify Blobs — nothing external.
 *
 *  ── AUTHENTICATION ──────────────────────────────────────────────────────
 *  Real username + password login, hashed with PBKDF2-SHA256 (built into
 *  Node — no native/compiled dependency, so the Netlify build never fails).
 *
 *    • On first deploy the admin account is seeded automatically:
 *          username: admin
 *          password: Katta@1998#
 *      (Override the seed BEFORE first deploy with optional env vars
 *       BCI_ADMIN_USER / BCI_ADMIN_PASSWORD. After first run the account
 *       lives in Netlify Blobs and is changed from the admin panel instead.)
 *
 *    • The plaintext password is NEVER stored and NEVER sent to the browser —
 *      only a salted hash is kept, and this file is a serverless function
 *      whose source is not web-served.
 *
 *    • Login (POST /api/login) verifies the password and returns a signed,
 *      expiring session token (HMAC-SHA256). The admin panel sends that token
 *      as the "X-Admin-Token" header on every write. The signing secret is
 *      generated once and persisted in Blobs, so no env var is required.
 *
 *    • Change credentials any time from Admin → Settings → "Change login".
 *    • Failed-login lockout: 5 wrong attempts locks that user for 15 minutes.
 *
 *  ── RESOURCES (all under /api/) ─────────────────────────────────────────
 *    login             POST (public)                → { token, username, expiresAt }
 *    me                GET  (admin)                 → { username }
 *    change-password   POST (admin)                 → { success }
 *    products          GET (public, paged/filtered) · POST · PUT ?id · DELETE ?id
 *    categories        GET (public) · POST (create & update, id in body) · DELETE ?id
 *    order             GET (admin) · POST (public submit) · PUT ?id · DELETE ?id
 *    rfq               GET (admin) · POST (public submit) · PUT ?id · DELETE ?id
 *    service-bookings  GET (admin) · POST (public submit) · PUT ?id · DELETE ?id
 *    blog              GET (public: published only; admin: all) · POST · PUT ?id · DELETE ?id
 *    media             GET (admin) · POST (admin upload) · DELETE ?id
 *    settings          GET (public=redacted, ?reveal=1=admin/full) · POST/PUT (admin)
 * ============================================================================
 */

'use strict';

const crypto = require('crypto');

// Loaded lazily & defensively: if the dependency failed to install/bundle we can
// still answer with a clear JSON error rather than crashing the function.
let _getStore = null;
function loadGetStore() {
  if (_getStore) return _getStore;
  const mod = require('@netlify/blobs');
  _getStore = mod.getStore;
  return _getStore;
}

// ── Config ──────────────────────────────────────────────────────────────────
const STORE_NAME     = 'bci-store';
const SEED_USERNAME  = process.env.BCI_ADMIN_USER     || 'admin';
const SEED_PASSWORD  = process.env.BCI_ADMIN_PASSWORD || 'Katta@1998#';
const PBKDF2_ITERS   = 210000;
const PBKDF2_KEYLEN  = 32;
const PBKDF2_DIGEST  = 'sha256';
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;  // 30 days
const MAX_FAILS      = 5;
const LOCK_MS        = 15 * 60 * 1000;            // 15 minutes

const SENSITIVE_SETTING_KEYS = [
  'admin_token', 'smtp_password', 'smtp_pass', 'smtp_user',
  'whatsapp_token', 'wa_token', 'green_api_token', 'green_api_instance',
  'api_key', 'secret', 'password'
];

// ── Storage helpers ─────────────────────────────────────────────────────────
// Netlify normally injects the Blobs credentials automatically. On some deploys
// that injection doesn't happen and the SDK throws MissingBlobsEnvironmentError.
// Netlify's own error text says the fix is to supply siteID + token manually, so
// we read those from environment variables and transparently retry. Automatic
// mode is always tried first; the manual credentials are only a fallback.
function manualCreds() {
  const siteID = process.env.BCI_SITE_ID || process.env.NETLIFY_SITE_ID || process.env.SITE_ID || '';
  const token = process.env.BCI_NETLIFY_TOKEN || process.env.NETLIFY_API_TOKEN ||
                process.env.NETLIFY_AUTH_TOKEN || process.env.NETLIFY_BLOBS_TOKEN || '';
  return (siteID && token) ? { siteID: siteID, token: token } : null;
}

function isBlobsEnvError(err) {
  if (!err) return false;
  if (err.name === 'MissingBlobsEnvironmentError') return true;
  const m = String(err.message || '');
  return m.indexOf('has not been configured to use Netlify Blobs') !== -1 ||
         m.indexOf('environment has not been configured') !== -1;
}

function buildStore(useManual) {
  const gs = loadGetStore();
  const opts = { name: STORE_NAME, consistency: 'strong' };
  if (useManual) {
    const c = manualCreds();
    if (c) { opts.siteID = c.siteID; opts.token = c.token; }
  }
  return gs(opts);
}

// Runs a storage operation, retrying once with explicit credentials if the
// automatic Blobs environment isn't available.
async function withStore(fn) {
  try {
    return await fn(buildStore(false));
  } catch (err) {
    if (isBlobsEnvError(err) && manualCreds()) {
      return await fn(buildStore(true));
    }
    throw err;
  }
}

function store() { return buildStore(false); }

async function readCollection(key, fallback) {
  const data = await withStore(function (st) { return st.get(key, { type: 'json' }); });
  return data == null ? fallback : data;
}
async function writeCollection(key, value) {
  await withStore(function (st) { return st.setJSON(key, value); });
  return value;
}

// ── Password hashing (PBKDF2, no external deps) ─────────────────────────────
function hashPassword(password, salt) {
  const useSalt = salt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.pbkdf2Sync(
    String(password), useSalt, PBKDF2_ITERS, PBKDF2_KEYLEN, PBKDF2_DIGEST
  ).toString('hex');
  return { salt: useSalt, hash: derived, iterations: PBKDF2_ITERS };
}
function verifyPassword(password, record) {
  if (!record || !record.salt || !record.hash) return false;
  const derived = crypto.pbkdf2Sync(
    String(password), record.salt,
    record.iterations || PBKDF2_ITERS, PBKDF2_KEYLEN, PBKDF2_DIGEST
  ).toString('hex');
  const a = Buffer.from(derived);
  const b = Buffer.from(record.hash);
  if (a.length !== b.length) return false;
  try { return crypto.timingSafeEqual(a, b); } catch (_) { return false; }
}

// ── Users (seeded once, then managed from the admin panel) ──────────────────
async function getUsers() {
  let users = await readCollection('users', null);
  if (users == null) {
    const seeded = hashPassword(SEED_PASSWORD);
    users = [{
      id: newId(),
      username: SEED_USERNAME,
      salt: seeded.salt,
      hash: seeded.hash,
      iterations: seeded.iterations,
      created_at: Date.now()
    }];
    await writeCollection('users', users);
  }
  return users;
}

// ── Session signing secret (generated once, persisted in Blobs) ─────────────
async function getAuthSecret() {
  let secret = await readCollection('auth_secret', null);
  if (secret == null) {
    secret = crypto.randomBytes(32).toString('hex');
    await writeCollection('auth_secret', secret);
  }
  return secret;
}
function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function signToken(payload, secret) {
  const body = b64url(JSON.stringify(payload));
  const sig  = b64url(crypto.createHmac('sha256', secret).update(body).digest());
  return body + '.' + sig;
}
function verifyToken(token, secret) {
  if (!token || typeof token !== 'string' || token.indexOf('.') === -1) return null;
  const [body, sig] = token.split('.');
  const expected = b64url(crypto.createHmac('sha256', secret).update(body).digest());
  const a = Buffer.from(sig || '');
  const b = Buffer.from(expected);
  if (a.length !== b.length) return null;
  try { if (!crypto.timingSafeEqual(a, b)) return null; } catch (_) { return null; }
  let payload;
  try { payload = JSON.parse(Buffer.from(body.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')); }
  catch (_) { return null; }
  if (!payload || !payload.exp || Date.now() > payload.exp) return null;
  return payload; // { uid, exp }
}

// ── Failed-login lockout (persisted) ────────────────────────────────────────
async function getLocks() { return readCollection('auth_locks', {}); }
async function isLocked(username) {
  const locks = await getLocks();
  const rec = locks[username.toLowerCase()];
  return !!(rec && rec.until && Date.now() < rec.until);
}
async function registerFailure(username) {
  const locks = await getLocks();
  const k = username.toLowerCase();
  const rec = locks[k] || { fails: 0, until: 0 };
  rec.fails += 1;
  if (rec.fails >= MAX_FAILS) { rec.until = Date.now() + LOCK_MS; rec.fails = 0; }
  locks[k] = rec;
  await writeCollection('auth_locks', locks);
}
async function clearFailures(username) {
  const locks = await getLocks();
  const k = username.toLowerCase();
  if (locks[k]) { delete locks[k]; await writeCollection('auth_locks', locks); }
}

// ── HTTP helpers ────────────────────────────────────────────────────────────
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-Admin-Token'
};
function json(statusCode, body) {
  return { statusCode, headers: Object.assign({ 'Content-Type': 'application/json' }, CORS), body: JSON.stringify(body) };
}
const ok           = (b) => json(200, b);
const created      = (b) => json(201, b);
const badRequest   = (m) => json(400, { error: m || 'Bad request' });
const unauthorized = ( ) => json(401, { error: 'Unauthorized — invalid or missing admin session' });
const notFound     = (m) => json(404, { error: m || 'Not found' });
const serverError  = (m) => json(500, { error: m || 'Server error' });

function newId() { return Date.now().toString(36) + Math.random().toString(36).slice(2, 8); }

function parseBody(event) {
  if (!event.body) return {};
  try {
    const raw = event.isBase64Encoded ? Buffer.from(event.body, 'base64').toString('utf8') : event.body;
    return JSON.parse(raw);
  } catch (_) { return null; }
}

// ── Default category seeds (first run only) ─────────────────────────────────
function seedCategories() {
  const names = [
    ['networking', 'Networking & Switching', '🌐'], ['routers', 'Routers & Firewalls', '🛡️'],
    ['wireless', 'Wireless & Access Points', '📶'], ['fiber', 'Fiber & Cabling', '🔌'],
    ['servers', 'Servers & Storage', '🖥️'], ['datacenter', 'Data Center', '🏢'],
    ['security', 'Security & Surveillance', '📹'], ['voip', 'VoIP & Unified Comms', '☎️'],
    ['power', 'Power & UPS', '🔋'], ['accessories', 'Accessories & Peripherals', '🧰'],
    ['software', 'Software & Licensing', '💿'], ['cloud', 'Cloud Services', '☁️'],
    ['workstations', 'Workstations & Laptops', '💻'], ['printing', 'Printing & Scanning', '🖨️'],
    ['iot', 'IoT & Smart Devices', '📡'], ['support', 'Support & Maintenance', '🛠️']
  ];
  return names.map(([key, name, emoji]) => ({ id: newId(), key, name, emoji, count: 0, image: '', created_at: Date.now() }));
}

// ── Generic collection CRUD ─────────────────────────────────────────────────
async function listGeneric(key, envelopeName, opts) {
  opts = opts || {};
  let items = await readCollection(key, []);
  if (opts.publishedOnly) items = items.filter((i) => i.published == null || Number(i.published) === 1);
  if (opts.limit) items = items.slice(0, opts.limit);
  const out = {}; out[envelopeName] = items; out.total = items.length;
  return ok(out);
}
async function createGeneric(key, body) {
  const items = await readCollection(key, []);
  const record = Object.assign({}, body, { id: body.id || newId(), created_at: Date.now() });
  items.unshift(record);
  await writeCollection(key, items);
  return created(record);
}
async function updateGeneric(key, id, body) {
  const items = await readCollection(key, []);
  const idx = items.findIndex((i) => String(i.id) === String(id));
  if (idx === -1) return notFound('Record not found');
  items[idx] = Object.assign({}, items[idx], body, { id: items[idx].id, updated_at: Date.now() });
  await writeCollection(key, items);
  return ok(items[idx]);
}
async function deleteGeneric(key, id) {
  const items = await readCollection(key, []);
  await writeCollection(key, items.filter((i) => String(i.id) !== String(id)));
  return ok({ success: true, deleted: id });
}

// ── Auth endpoints ──────────────────────────────────────────────────────────
async function handleLogin(body) {
  if (body == null) return badRequest('Malformed JSON');
  const username = (body.username || '').trim();
  const password = body.password || '';
  if (!username || !password) return badRequest('Username and password are required');

  if (await isLocked(username)) {
    return json(423, { error: 'Too many failed attempts. Try again in a few minutes.' });
  }

  const users = await getUsers();
  const user = users.find((u) => u.username.toLowerCase() === username.toLowerCase());
  // Always run a hash comparison to avoid leaking which usernames exist (timing).
  const valid = user ? verifyPassword(password, user) : verifyPassword(password, { salt: 'x', hash: 'y', iterations: PBKDF2_ITERS });

  if (!user || !valid) {
    await registerFailure(username);
    return json(401, { error: 'Invalid username or password' });
  }

  await clearFailures(username);
  const secret = await getAuthSecret();
  const exp = Date.now() + SESSION_TTL_MS;
  const token = signToken({ uid: user.id, exp }, secret);
  return ok({ token, username: user.username, expiresAt: exp });
}

async function handleMe(authUid) {
  const users = await getUsers();
  const user = users.find((u) => u.id === authUid);
  if (!user) return unauthorized();
  return ok({ username: user.username });
}

async function handleChangePassword(authUid, body) {
  if (body == null) return badRequest('Malformed JSON');
  const current = body.currentPassword || '';
  const newPass = body.newPassword || '';
  const newUser = (body.newUsername || '').trim();
  if (!newPass || newPass.length < 6) return badRequest('New password must be at least 6 characters');

  const users = await getUsers();
  const idx = users.findIndex((u) => u.id === authUid);
  if (idx === -1) return unauthorized();
  if (!verifyPassword(current, users[idx])) return json(401, { error: 'Current password is incorrect' });

  const h = hashPassword(newPass);
  users[idx] = Object.assign({}, users[idx], {
    salt: h.salt, hash: h.hash, iterations: h.iterations,
    username: newUser || users[idx].username, updated_at: Date.now()
  });
  await writeCollection('users', users);
  return ok({ success: true, username: users[idx].username });
}

// ── Resource: products ──────────────────────────────────────────────────────
async function handleProducts(method, id, query, body, authed) {
  if (method === 'GET') {
    let items = await readCollection('products', []);
    if (query.condition && query.condition !== 'all')
      items = items.filter((p) => (p.condition || '').toLowerCase() === query.condition.toLowerCase());
    if (query.cat)
      items = items.filter((p) => String(p.cat_id) === String(query.cat) || (p.cat_key && p.cat_key === query.cat));
    if (query.search) {
      const q = query.search.toLowerCase();
      items = items.filter((p) => (p.name || '').toLowerCase().includes(q) || (p.sci || '').toLowerCase().includes(q) || (p.desc || '').toLowerCase().includes(q));
    }
    const total = items.length;
    const page = Math.max(0, parseInt(query.page, 10) || 0);
    const limit = parseInt(query.limit, 10) || 0;
    if (limit > 0) items = items.slice(page * limit, page * limit + limit);
    return ok({ products: items, total });
  }
  if (!authed) return unauthorized();
  if (method === 'POST') return createGeneric('products', body);
  if (method === 'PUT')   { if (!id) return badRequest('Missing ?id'); return updateGeneric('products', id, body); }
  if (method === 'DELETE'){ if (!id) return badRequest('Missing ?id'); return deleteGeneric('products', id); }
  return badRequest('Unsupported method');
}

// ── Resource: categories ────────────────────────────────────────────────────
async function handleCategories(method, id, query, body, authed) {
  if (method === 'GET') {
    let items = await readCollection('categories', null);
    if (items == null) { items = seedCategories(); await writeCollection('categories', items); }
    return ok({ categories: items });
  }
  if (!authed) return unauthorized();
  if (method === 'POST') {
    const items = await readCollection('categories', []);
    if (body.id) {
      const idx = items.findIndex((c) => String(c.id) === String(body.id));
      if (idx !== -1) {
        items[idx] = Object.assign({}, items[idx], body, { updated_at: Date.now() });
        await writeCollection('categories', items);
        return ok(items[idx]);
      }
    }
    const record = Object.assign({}, body, { id: body.id || newId(), created_at: Date.now() });
    items.unshift(record);
    await writeCollection('categories', items);
    return created(record);
  }
  if (method === 'DELETE') { if (!id) return badRequest('Missing ?id'); return deleteGeneric('categories', id); }
  return badRequest('Unsupported method');
}

// ── Email notifications (best-effort; a mail failure never blocks an order) ──
async function sendOrderNotification(settings, key, record) {
  try {
    if (!settings) return;
    var host = settings.smtp_host, user = settings.smtp_username, pass = settings.smtp_password;
    var to = settings.email_notify_to;
    if (!host || !user || !pass || !to) return;  // SMTP not configured yet
    var nodemailer = require('nodemailer');       // lazy — only loaded when configured
    var port = parseInt(settings.smtp_port, 10) || 587;
    var enc = String(settings.smtp_encryption || '').toLowerCase();
    var secure = enc === 'ssl' || port === 465;
    var transporter = nodemailer.createTransport({
      host: host, port: port, secure: secure,
      auth: { user: user, pass: pass }, tls: { rejectUnauthorized: false }
    });
    var from = settings.email_from_address || user;
    var subject, lines = [];
    if (key === 'orders') {
      subject = 'New Order \u2014 ' + (record.name || 'Customer') + ' \u2014 R' + (record.total || 0);
      lines.push('NEW ORDER');
      lines.push('Customer: ' + (record.name || ''));
      if (record.company) lines.push('Company: ' + record.company);
      lines.push('Phone: ' + (record.phone || ''));
      if (record.email) lines.push('Email: ' + record.email);
      if (record.address) lines.push('Address: ' + record.address);
      lines.push('Payment: ' + (record.payment || ''));
      lines.push('Total: R' + (record.total || 0));
      lines.push(''); lines.push('Items:');
      (record.items || []).forEach(function (it) {
        lines.push('  - ' + (it.name || '') + (it.variantText ? (' [' + it.variantText + ']') : '') +
          ' x' + (it.qty || 1) + ' = R' + ((it.price || 0) * (it.qty || 1)));
      });
    } else {
      subject = (key === 'rfqs' ? 'New Quote Request' : 'New Service Booking') + ' \u2014 ' + (record.name || '');
      lines.push(key === 'rfqs' ? 'NEW QUOTE REQUEST' : 'NEW SERVICE BOOKING');
      Object.keys(record).forEach(function (k) {
        if (k === 'id' || k === 'created_at' || k === 'status') return;
        var v = record[k];
        if (v && typeof v === 'object') v = JSON.stringify(v);
        lines.push(k + ': ' + v);
      });
    }
    lines.push(''); lines.push('\u2014 Bongani Corporate Industries website');
    await transporter.sendMail({ from: from, to: to, subject: subject, text: lines.join('\n') });
    console.log('[api] notification email sent for', key, record.id);
  } catch (e) {
    console.error('[api] email notify failed:', e && e.message);  // swallowed on purpose
  }
}

// ── Resource: order / rfq / service-bookings ────────────────────────────────
async function handleSubmissions(key, method, id, query, body, authed) {
  if (method === 'POST') {
    if (body == null) return badRequest('Malformed JSON');
    var items = await readCollection(key, []);
    var record = Object.assign({ status: 'new' }, body, { id: newId(), created_at: Date.now() });
    items.unshift(record);
    await writeCollection(key, items);
    try { var settings = await readCollection('settings', {}); await sendOrderNotification(settings, key, record); }
    catch (e) { console.error('[api] notify error:', e && e.message); }
    return created(record);
  }
  if (!authed) return unauthorized();
  if (method === 'GET')    return listGeneric(key, 'items');
  if (method === 'PUT')    { if (!id) return badRequest('Missing ?id'); return updateGeneric(key, id, body); }
  if (method === 'DELETE') { if (!id) return badRequest('Missing ?id'); return deleteGeneric(key, id); }
  return badRequest('Unsupported method');
}

// ── Resource: blog ──────────────────────────────────────────────────────────
async function handleBlog(method, id, query, body, authed) {
  if (method === 'GET') {
    const limit = parseInt(query.limit, 10) || 0;
    if (authed) return listGeneric('blog', 'posts', { limit: limit || undefined });
    return listGeneric('blog', 'posts', { publishedOnly: true, limit: limit || undefined });
  }
  if (!authed) return unauthorized();
  if (method === 'POST') return createGeneric('blog', body);
  if (method === 'PUT')  { if (!id) return badRequest('Missing ?id'); return updateGeneric('blog', id, body); }
  if (method === 'DELETE'){ if (!id) return badRequest('Missing ?id'); return deleteGeneric('blog', id); }
  return badRequest('Unsupported method');
}

// ── Resource: media ─────────────────────────────────────────────────────────
async function handleMedia(method, id, query, body, authed) {
  if (!authed) return unauthorized();
  if (method === 'GET') { const items = await readCollection('media', []); return ok({ media: items }); }
  if (method === 'POST') {
    if (body == null) return badRequest('Malformed JSON');
    if (!body.dataUrl) return badRequest('Missing dataUrl');
    const items = await readCollection('media', []);
    const record = { id: newId(), filename: body.filename || 'upload', url: body.dataUrl, created_at: Date.now() };
    items.unshift(record);
    await writeCollection('media', items);
    return created({ id: record.id, url: record.url, filename: record.filename });
  }
  if (method === 'DELETE') { if (!id) return badRequest('Missing ?id'); return deleteGeneric('media', id); }
  return badRequest('Unsupported method');
}

// ── Resource: settings ──────────────────────────────────────────────────────
function redactSettings(settings) {
  const clone = Object.assign({}, settings);
  for (const k of Object.keys(clone)) {
    const lower = k.toLowerCase();
    if (SENSITIVE_SETTING_KEYS.some((s) => lower.includes(s))) { if (clone[k]) clone[k] = '••••••••'; }
  }
  return clone;
}
async function handleSettings(method, query, body, authed) {
  if (method === 'GET') {
    const settings = await readCollection('settings', {});
    if (query.reveal === '1') { if (!authed) return unauthorized(); return ok(settings); }
    return ok(redactSettings(settings));
  }
  if (!authed) return unauthorized();
  if (method === 'POST' || method === 'PUT') {
    if (body == null) return badRequest('Malformed JSON');
    const current = await readCollection('settings', {});
    const incoming = Object.assign({}, body);
    for (const k of Object.keys(incoming)) { if (incoming[k] === '••••••••') delete incoming[k]; }
    const merged = Object.assign({}, current, incoming, { updated_at: Date.now() });
    await writeCollection('settings', merged);
    return ok(merged);
  }
  return badRequest('Unsupported method');
}

// ── Router ──────────────────────────────────────────────────────────────────
function resourceFromPath(path) {
  const parts = (path || '').split('/').filter(Boolean);
  const apiIdx = parts.lastIndexOf('api');
  if (apiIdx !== -1 && parts[apiIdx + 1]) return parts[apiIdx + 1];
  return parts[parts.length - 1] || '';
}

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return { statusCode: 204, headers: CORS, body: '' };

  const method   = event.httpMethod;
  const headers  = event.headers || {};
  const query    = event.queryStringParameters || {};
  const id       = query.id || null;
  const resource = resourceFromPath(event.path);

  let body = {};
  if (method === 'POST' || method === 'PUT') {
    body = parseBody(event);
    if (body === null) return badRequest('Request body is not valid JSON');
  }

  try {
    // Public auth endpoint first (no token needed).
    if (resource === 'login' && method === 'POST') return await handleLogin(body);

    // Resolve session token → authed + which user.
    const token   = headers['x-admin-token'] || headers['X-Admin-Token'] || '';
    let authed = false, authUid = null;
    if (token) {
      const secret  = await getAuthSecret();
      const payload = verifyToken(token, secret);
      if (payload) { authed = true; authUid = payload.uid; }
    }

    switch (resource) {
      case 'me':              return authed ? await handleMe(authUid) : unauthorized();
      case 'change-password': return authed ? await handleChangePassword(authUid, body) : unauthorized();
      case 'products':        return await handleProducts(method, id, query, body, authed);
      case 'categories':      return await handleCategories(method, id, query, body, authed);
      case 'order':
      case 'orders':          return await handleSubmissions('orders', method, id, query, body, authed);
      case 'rfq':             return await handleSubmissions('rfqs', method, id, query, body, authed);
      case 'service-bookings':return await handleSubmissions('bookings', method, id, query, body, authed);
      case 'blog':            return await handleBlog(method, id, query, body, authed);
      case 'media':           return await handleMedia(method, id, query, body, authed);
      case 'settings':        return await handleSettings(method, query, body, authed);
      case 'health': {
        var blobsOk = false, blobsError = null, mode = 'auto';
        try {
          await writeCollection('__healthcheck__', { ts: Date.now() });
          var v = await readCollection('__healthcheck__', null);
          blobsOk = !!v;
          if (manualCreds()) mode = 'auto-or-manual';
        } catch (e) { blobsError = (e && e.message) ? e.message.split('\n')[0] : String(e); }
        var creds = manualCreds();
        return ok({
          ok: true, ts: Date.now(), blobs: blobsOk, blobsError: blobsError,
          storeMode: mode,
          env: {
            hasSiteId: !!(process.env.BCI_SITE_ID || process.env.NETLIFY_SITE_ID || process.env.SITE_ID),
            hasToken: !!(process.env.BCI_NETLIFY_TOKEN || process.env.NETLIFY_API_TOKEN || process.env.NETLIFY_AUTH_TOKEN || process.env.NETLIFY_BLOBS_TOKEN),
            manualCredsReady: !!creds,
            context: process.env.CONTEXT || null,
            deployId: process.env.DEPLOY_ID || null
          },
          hint: blobsOk
            ? 'Backend and database are working.'
            : (creds
                ? 'Blobs still unavailable even with manual credentials — check that the token is a valid Netlify Personal Access Token and the Site ID is correct.'
                : 'Database not available. Add environment variables BCI_SITE_ID and BCI_NETLIFY_TOKEN in Netlify (Site settings > Environment variables), then redeploy. See setup.md.')
        });
      }
      default:                return notFound('Unknown endpoint: /api/' + resource);
    }
  } catch (err) {
    var emsg = (err && err.message) || String(err);
    console.error('[api] error on', method, resource, '-', emsg);
    if (emsg.indexOf('Cannot find module') !== -1) {
      return json(503, { error: 'Backend dependency missing (' + emsg + '). The Netlify build did not install dependencies. Redeploy from GitHub so npm install runs.' });
    }
    if ((err && err.name === 'MissingBlobsEnvironmentError') || emsg.indexOf('Blobs') !== -1) {
      return json(503, { error: 'Database unavailable: Netlify Blobs is not configured on this deploy. FIX: in Netlify go to Site configuration > Environment variables and add BCI_SITE_ID (your Site ID) and BCI_NETLIFY_TOKEN (a Netlify personal access token), then redeploy. Open /diagnose.html on your site for step-by-step help.' });
    }
    return serverError('Unexpected server error');
  }
};
