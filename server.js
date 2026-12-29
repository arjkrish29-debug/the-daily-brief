const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

function loadEnvFile() {
  const envPath = path.join(__dirname, '.env');
  if (!fs.existsSync(envPath)) return;
  for (const line of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
    const match = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (match && process.env[match[1]] === undefined) process.env[match[1]] = match[2].replace(/^(['"])(.*)\1$/, '$2');
  }
}
loadEnvFile();
function localCookieSecret() {
  const secretPath = path.join(__dirname, '.cookie-secret');
  try { return fs.readFileSync(secretPath, 'utf8').trim(); }
  catch { const secret = crypto.randomBytes(48).toString('base64url'); try { fs.writeFileSync(secretPath, secret, { flag: 'wx', mode: 0o600 }); } catch {} return fs.readFileSync(secretPath, 'utf8').trim(); }
}
const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY;
const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET;
const PRICE_ID = process.env.STRIPE_PRICE_ID;
const PAYMENT_LINK_URL = process.env.STRIPE_PAYMENT_LINK_URL;
const APP_URL = process.env.APP_URL || `http://localhost:${PORT}`;
const STRIPE_CONFIGURED = !!(PAYMENT_LINK_URL || (STRIPE_SECRET_KEY && PRICE_ID));
const COOKIE_SECRET = process.env.COOKIE_SECRET || localCookieSecret();
const DB_FILE = path.join(ROOT, 'accounts.json');

const FEEDS = [
  { category: 'TOP STORIES', source: 'NPR', host: 'npr.org', url: 'https://feeds.npr.org/1001/rss.xml' },
  { category: 'WORLD', source: 'NPR', host: 'npr.org', url: 'https://feeds.npr.org/1004/rss.xml' },
  { category: 'BUSINESS', source: 'NPR', host: 'npr.org', url: 'https://feeds.npr.org/1006/rss.xml' },
  { category: 'TECHNOLOGY', source: 'NPR', host: 'npr.org', url: 'https://feeds.npr.org/1019/rss.xml' },
  { category: 'SCIENCE', source: 'NPR', host: 'npr.org', url: 'https://feeds.npr.org/1007/rss.xml' },
  { category: 'HEALTH', source: 'NPR', host: 'npr.org', url: 'https://feeds.npr.org/1128/rss.xml' },
  { category: 'WORLD', source: 'Al Jazeera', host: 'aljazeera.com', url: 'https://www.aljazeera.com/xml/rss/all.xml' },
  { category: 'WORLD', source: 'The Guardian', host: 'theguardian.com', url: 'https://www.theguardian.com/world/rss' },
  { category: 'TOP STORIES', source: 'CBC News', host: 'cbc.ca', url: 'https://www.cbc.ca/webfeed/rss/rss-topstories' },
];
const NEWS_REFRESH_MS = 5 * 60 * 1000;
let newsCache = [];
let newsUpdatedAt = null;
let newsAttemptAt = 0;

function send(res, status, body, headers = {}) { res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', ...headers }); res.end(JSON.stringify(body)); }
function cookieValue(req, name) { const raw = req.headers.cookie || ''; const hit = raw.split('; ').find(x => x.startsWith(name + '=')); return hit ? decodeURIComponent(hit.slice(name.length + 1)) : ''; }
function sign(value) { return crypto.createHmac('sha256', COOKIE_SECRET || 'development-only').update(value).digest('hex'); }
function setCookie(res, name, value, maxAge = 60 * 60 * 24 * 30) { res.setHeader('Set-Cookie', `${name}=${encodeURIComponent(value)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${APP_URL.startsWith('https:') ? '; Secure' : ''}`); }
function validSignature(value) { const i = value.lastIndexOf('.'); if (i < 0) return null; const id = value.slice(0, i), sig = value.slice(i + 1); if (!/^[a-f0-9]{64}$/.test(sig)) return null; return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(sign(id))) ? id : null; }
function readDb() { try { return JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch { return { users: [], sessions: {} }; } }
function writeDb(db) { fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), { mode: 0o600 }); }
function currentUser(req) { const sid = validSignature(cookieValue(req, 'current_session')); if (!sid) return null; const db = readDb(); const session = db.sessions[sid]; if (!session || session.expiresAt < Date.now()) return null; return db.users.find(u => u.id === session.userId) || null; }
function createSession(res, db, user) { const sid = crypto.randomBytes(32).toString('hex'); db.sessions[sid] = { userId: user.id, expiresAt: Date.now() + 30 * 86400000 }; writeDb(db); setCookie(res, 'current_session', `${sid}.${sign(sid)}`); }
function safeUser(user) { return user ? { id: user.id, email: user.email } : null; }
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) { return new Promise((resolve, reject) => crypto.scrypt(password, salt, 64, (err, key) => err ? reject(err) : resolve({ salt, hash: key.toString('hex') }))); }
function decodeXml(value) { return value.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').replace(/&#(x?[0-9a-f]+);/gi, (_, code) => { const n = code[0].toLowerCase() === 'x' ? parseInt(code.slice(1), 16) : parseInt(code, 10); return Number.isFinite(n) ? String.fromCodePoint(n) : ''; }).replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;|&#39;/g, "'"); }
function textTag(xml, tag) { const safeTag = tag.replace(':', '\\:'); const match = xml.match(new RegExp(`<${safeTag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${safeTag}\\s*>`, 'i')); return match ? decodeXml(match[1]).replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim() : ''; }
function parseFeed(xml, feed) {
  const { category, source, host } = feed;
  return [...xml.matchAll(/<item\b[^>]*>([\s\S]*?)<\/item>/gi)].map(([, item]) => {
    const title = textTag(item, 'title'); const description = textTag(item, 'description'); const linkText = textTag(item, 'link'); const dateText = textTag(item, 'pubDate');
    let link; try { link = new URL(linkText); } catch { return null; }
    if (!['http:', 'https:'].includes(link.protocol) || !(link.hostname === host || link.hostname.endsWith(`.${host}`))) return null;
    const publishedAt = Date.parse(dateText); if (!title || !description || (Number.isFinite(publishedAt) && Date.now() - publishedAt > 7 * 86400000)) return null;
    const cleanDeck = description.length > 240 ? `${description.slice(0, 237).replace(/\s+\S*$/, '')}…` : description;
    const id = crypto.createHash('sha256').update(link.href).digest('hex').slice(0, 20);
    const image = category === 'TECHNOLOGY' ? '◈' : category === 'BUSINESS' ? '◌' : category === 'HEALTH' ? '✳' : category === 'CULTURE' ? '♫' : category === 'WORLD' ? '◎' : '〰';
    return { id, category, title, deck: cleanDeck, author: source, source, url: link.href, publishedAt: Number.isFinite(publishedAt) ? new Date(publishedAt).toISOString() : null, image };
  }).filter(Boolean);
}
function freePreviewStories(items) {
  const today = new Date().toDateString();
  const isToday = item => item.publishedAt && new Date(item.publishedAt).toDateString() === today;
  return [...items.filter(isToday).slice(0, 3), ...items.filter(item => !isToday(item)).slice(0, 6)];
}
let newsRefreshPromise = null;
async function refreshNews() {
  if (Date.now() - newsAttemptAt < NEWS_REFRESH_MS) return newsCache;
  if (newsRefreshPromise) return newsRefreshPromise;
  newsAttemptAt = Date.now();
  newsRefreshPromise = (async () => {
    const results = await Promise.allSettled(FEEDS.map(async feed => {
      const response = await fetch(feed.url, { signal: AbortSignal.timeout(10000), headers: { 'user-agent': 'TheCurrentNewsReader/1.0 (RSS headline attribution)' } });
      if (!response.ok) throw new Error(`Feed returned ${response.status}`);
      return parseFeed(await response.text(), feed);
    }));
    const items = results.flatMap(result => result.status === 'fulfilled' ? result.value : []);
    const unique = [...new Map(items.map(item => [item.url, item])).values()].sort((a, b) => Date.parse(b.publishedAt || 0) - Date.parse(a.publishedAt || 0)).slice(0, 90);
    if (unique.length) { newsCache = unique; newsUpdatedAt = new Date().toISOString(); console.log(`Refreshed ${unique.length} live headlines from publisher feeds.`); }
    if (!newsCache.length) { newsAttemptAt = 0; throw new Error('The live news feeds are temporarily unavailable. Please try again shortly.'); }
    return newsCache;
  })().finally(() => { newsRefreshPromise = null; });
  return newsRefreshPromise;
}
async function stripe(pathname, method = 'GET', params) {
  if (!STRIPE_SECRET_KEY) throw new Error('Stripe is not configured. Add STRIPE_SECRET_KEY to .env.');
  const url = new URL(`https://api.stripe.com/v1/${pathname}`);
  const opts = { method, headers: { Authorization: `Bearer ${STRIPE_SECRET_KEY}` } };
  if (params) { opts.headers['content-type'] = 'application/x-www-form-urlencoded'; opts.body = new URLSearchParams(params).toString(); }
  const response = await fetch(url, opts); const data = await response.json();
  if (!response.ok) throw new Error(data.error?.message || 'Stripe request failed');
  return data;
}
async function subscriber(req) {
  const user = currentUser(req); if (!user?.stripeSubscriptionId) return false;
  try {
    const sub = await stripe(`subscriptions/${encodeURIComponent(user.stripeSubscriptionId)}`);
    return ['active', 'trialing'].includes(sub.status);
  } catch { return false; }
}
async function body(req) { let data = ''; for await (const chunk of req) { data += chunk; if (data.length > 100000) throw new Error('Request too large'); } return data; }
function verifyWebhook(raw, header) {
  if (!STRIPE_WEBHOOK_SECRET) return false;
  const fields = (header || '').split(',').map(x => x.trim().split('='));
  const timestamp = Number(fields.find(([key]) => key === 't')?.[1]);
  const signatures = fields.filter(([key]) => key === 'v1').map(([, value]) => value);
  if (!Number.isFinite(timestamp) || Math.abs(Date.now() / 1000 - timestamp) > 300) return false;
  const signed = `${timestamp}.${raw}`; const expected = crypto.createHmac('sha256', STRIPE_WEBHOOK_SECRET).update(signed).digest('hex');
  return signatures.some(sig => /^[a-f0-9]{64}$/.test(sig) && crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(sig)));
}
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, APP_URL);
  try {
    if (req.method === 'GET' && url.pathname === '/api/status') { const user = currentUser(req); return send(res, 200, { user: safeUser(user), subscribed: !!(user && await subscriber(req)), stripeConfigured: STRIPE_CONFIGURED, stripeVerificationConfigured: !!STRIPE_SECRET_KEY, newsUpdatedAt }); }
    if (req.method === 'POST' && ['/api/signup', '/api/login'].includes(url.pathname)) {
      const input = JSON.parse(await body(req)); const email = String(input.email || '').trim().toLowerCase(); const password = String(input.password || '');
      if (!/^\S+@\S+\.\S+$/.test(email)) return send(res, 400, { error: 'Enter a valid email address.' });
      if (password.length < 10 || password.length > 200) return send(res, 400, { error: 'Use a password between 10 and 200 characters.' });
      const db = readDb(); let user = db.users.find(u => u.email === email);
      if (url.pathname === '/api/signup') {
        if (user) return send(res, 409, { error: 'An account with that email already exists. Log in instead.' });
        const credentials = await hashPassword(password); user = { id: crypto.randomUUID(), email, passwordSalt: credentials.salt, passwordHash: credentials.hash, stripeSubscriptionId: null, createdAt: new Date().toISOString() }; db.users.push(user);
      } else {
        if (!user) return send(res, 401, { error: 'Email or password is incorrect.' });
        const credentials = await hashPassword(password, user.passwordSalt);
        if (!crypto.timingSafeEqual(Buffer.from(credentials.hash, 'hex'), Buffer.from(user.passwordHash, 'hex'))) return send(res, 401, { error: 'Email or password is incorrect.' });
      }
      createSession(res, db, user); return send(res, 200, { user: safeUser(user) });
    }
    if (req.method === 'POST' && url.pathname === '/api/logout') {
      const signed = cookieValue(req, 'current_session'); const sid = validSignature(signed); const db = readDb(); if (sid) delete db.sessions[sid]; writeDb(db); setCookie(res, 'current_session', '', 0); return send(res, 200, { loggedOut: true });
    }
    if (req.method === 'POST' && url.pathname === '/api/checkout') {
      if (!PAYMENT_LINK_URL && (!STRIPE_SECRET_KEY || !PRICE_ID)) return send(res, 503, { error: 'Set STRIPE_SECRET_KEY and either STRIPE_PRICE_ID or STRIPE_PAYMENT_LINK_URL in .env, then restart the server.' });
      const user = currentUser(req); if (!user) return send(res, 401, { error: 'Log in or create an account before subscribing.' });
      if (STRIPE_SECRET_KEY && await subscriber(req)) return send(res, 409, { error: 'This account already has an active subscription. Use Manage billing in your account.' });
      if (PAYMENT_LINK_URL) {
        const paymentUrl = new URL(PAYMENT_LINK_URL);
        paymentUrl.searchParams.set('client_reference_id', user.id);
        paymentUrl.searchParams.set('prefilled_email', user.email);
        return send(res, 200, { url: paymentUrl.toString() });
      }
      const sessionParams = { mode: 'subscription', 'line_items[0][price]': PRICE_ID, 'line_items[0][quantity]': '1', client_reference_id: user.id, 'metadata[user_id]': user.id, 'subscription_data[metadata][user_id]': user.id, success_url: `${APP_URL}/?checkout=success&session_id={CHECKOUT_SESSION_ID}`, cancel_url: `${APP_URL}/?checkout=cancelled`, allow_promotion_codes: 'true' };
      if (user.stripeCustomerId) sessionParams.customer = user.stripeCustomerId; else sessionParams.customer_email = user.email;
      const session = await stripe('checkout/sessions', 'POST', sessionParams);
      return send(res, 200, { url: session.url });
    }
    if (req.method === 'POST' && url.pathname === '/api/billing-portal') {
      const user = currentUser(req); if (!user) return send(res, 401, { error: 'Log in to manage billing.' });
      if (!STRIPE_SECRET_KEY) return send(res, 503, { error: 'Add STRIPE_SECRET_KEY to .env to manage billing.' });
      let customer = user.stripeCustomerId;
      if (!customer && user.stripeSubscriptionId) { const sub = await stripe(`subscriptions/${encodeURIComponent(user.stripeSubscriptionId)}`); customer = typeof sub.customer === 'string' ? sub.customer : sub.customer?.id; }
      if (!customer) return send(res, 409, { error: 'No Stripe customer is linked to this account yet.' });
      const portal = await stripe('billing_portal/sessions', 'POST', { customer, return_url: APP_URL });
      return send(res, 200, { url: portal.url });
    }
    if (req.method === 'POST' && url.pathname === '/api/cancel-plan') {
      const user = currentUser(req); if (!user) return send(res, 401, { error: 'Log in to cancel your plan.' });
      if (!STRIPE_SECRET_KEY) return send(res, 503, { error: 'Stripe billing is not configured.' });
      if (!user.stripeSubscriptionId) return send(res, 409, { error: 'There is no active subscription on this account.' });
      const canceled = await stripe(`subscriptions/${encodeURIComponent(user.stripeSubscriptionId)}`, 'DELETE');
      if (canceled.status !== 'canceled') return send(res, 502, { error: 'Stripe did not confirm immediate cancellation. Check billing settings and try again.' });
      return send(res, 200, { canceled: true, accessEndsNow: true });
    }
    if (req.method === 'GET' && url.pathname === '/api/checkout/complete') {
      const user = currentUser(req); if (!user) return send(res, 401, { error: 'Log in to finish linking your subscription.' });
      const id = url.searchParams.get('session_id');
      if (!id) return send(res, 400, { error: 'Missing Checkout Session ID.' });
      if (!STRIPE_SECRET_KEY) return send(res, 503, { error: 'Checkout returned, but STRIPE_SECRET_KEY is blank. Add it to .env, restart the server, then reload this page to verify and unlock your subscription.' });
      const s = await stripe(`checkout/sessions/${encodeURIComponent(id)}`);
      const checkoutEmail = s.customer_details?.email || s.customer_email;
      const belongsToUser = s.client_reference_id === user.id || (checkoutEmail && checkoutEmail.toLowerCase() === user.email);
      if (s.status !== 'complete' || s.mode !== 'subscription' || !s.subscription || !belongsToUser) return send(res, 403, { error: 'This checkout does not match the signed-in account.' });
      const db = readDb(); const stored = db.users.find(u => u.id === user.id); stored.stripeSubscriptionId = typeof s.subscription === 'string' ? s.subscription : s.subscription.id; stored.stripeCustomerId = typeof s.customer === 'string' ? s.customer : s.customer?.id || null; writeDb(db);
      if (!(await subscriber(req))) return send(res, 402, { error: 'Stripe is still confirming the subscription. Please refresh in a moment.' });
      return send(res, 200, { subscribed: true });
    }
    if (req.method === 'GET' && url.pathname === '/api/news/preview') {
      const live = await refreshNews();
      const articles = freePreviewStories(live);
      return send(res, 200, { articles, totalStories: live.length, todayStories: articles.filter(a => a.publishedAt && new Date(a.publishedAt).toDateString() === new Date().toDateString()).length, archiveStories: articles.filter(a => !a.publishedAt || new Date(a.publishedAt).toDateString() !== new Date().toDateString()).length, updatedAt: newsUpdatedAt, preview: true });
    }
    if (req.method === 'GET' && url.pathname === '/api/news') {
      if (!(await subscriber(req))) return send(res, 402, { error: 'A current subscription is required.' });
      const live = await refreshNews();
      return send(res, 200, { articles: live, updatedAt: newsUpdatedAt, refreshEveryMinutes: NEWS_REFRESH_MS / 60000 });
    }
    if (req.method === 'GET' && url.pathname.startsWith('/api/article/')) {
      const id = url.pathname.split('/').pop();
      const live = await refreshNews(); const article = live.find(a => a.id === id);
      if (!article) return send(res, 404, { error: 'Story not found in the latest edition.' });
      if (!(await subscriber(req)) && !freePreviewStories(live).some(a => a.id === id)) return send(res, 402, { error: 'Subscribe to read this story. Three stories from today and six recent stories are free.' });
      return send(res, 200, { article });
    }
    if (req.method === 'POST' && url.pathname === '/api/stripe/webhook') {
      const raw = await body(req); if (!verifyWebhook(raw, req.headers['stripe-signature'])) return send(res, 400, { error: 'Invalid webhook signature.' });
      const event = JSON.parse(raw); const object = event.data?.object || {}; const db = readDb();
      const customerId = typeof object.customer === 'string' ? object.customer : object.customer?.id;
      const customerEmail = object.customer_details?.email || object.customer_email;
      const user = db.users.find(u => u.id === (object.client_reference_id || object.metadata?.user_id) || (customerId && u.stripeCustomerId === customerId) || (customerEmail && u.email === customerEmail.toLowerCase()));
      if (user) {
        if (customerId) user.stripeCustomerId = customerId;
        if (event.type === 'checkout.session.completed' && object.subscription) user.stripeSubscriptionId = typeof object.subscription === 'string' ? object.subscription : object.subscription.id;
        if (event.type.startsWith('customer.subscription.') && object.id) user.stripeSubscriptionId = object.id;
        writeDb(db);
      }
      return send(res, 200, { received: true, type: event.type });
    }
    if (req.method === 'GET' && (url.pathname === '/' || url.pathname.endsWith('.css') || url.pathname.endsWith('.js'))) {
      const file = url.pathname === '/' ? 'index.html' : path.basename(url.pathname);
      const type = file.endsWith('.css') ? 'text/css' : file.endsWith('.js') ? 'text/javascript' : 'text/html';
      const content = fs.readFileSync(path.join(ROOT, file)); res.writeHead(200, { 'content-type': `${type}; charset=utf-8` }); return res.end(content);
    }
    send(res, 404, { error: 'Not found.' });
  } catch (err) { send(res, 500, { error: err.message || 'Something went wrong.' }); }
});
server.listen(PORT, '0.0.0.0', () => {
  console.log(`The Daily Brief is running at ${APP_URL}`);
  refreshNews().catch(err => console.warn(`Initial live news refresh failed: ${err.message}`));
  const newsTimer = setInterval(() => refreshNews().catch(err => console.warn(`Live news refresh failed: ${err.message}`)), NEWS_REFRESH_MS);
  newsTimer.unref();
});
