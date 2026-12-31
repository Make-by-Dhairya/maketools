import express from 'express';
import crypto from 'node:crypto';

// Built-in rows. More can be added for Make sites, but only for secret-type names,
// so endpoints and bucket names stay in each server's env.
const SITE_RE = /^make[a-z0-9-]{1,30}$/;
const NAME_RE = /^[A-Z][A-Z0-9_]{0,50}_(KEY|KEY_ID|SECRET|TOKEN)$/;
export const SITES = {
  makeqr: ['GEMINI_API_KEY', 'SAFE_BROWSING_API_KEY'],
  makeai: ['GEMINI_API_KEY'],
  maketransfer: ['R2_ACCESS_KEY_ID', 'R2_SECRET_ACCESS_KEY', 'VIRUSTOTAL_API_KEY'],
};
// Server addresses the portal can check. Only Make hosts are ever requested.
export const URLS = {
  makeqr: 'https://makeqr-dg85.onrender.com',
  makeai: 'https://makeai-api.onrender.com',
  maketransfer: 'https://maketranfer-tkpl.onrender.com',
  makeconvert: 'https://makeconvert-api.onrender.com',
};
const HOST_RE = /^make[a-z0-9-]*\.(onrender\.com|web\.app)$/;
const SESSION_MS = 30 * 60e3;
const hash = (s) => crypto.createHash('sha256').update(String(s)).digest();

// store: { list() -> [site], get(site) -> {NAME: {value, updatedAt}}, set(site, name, entry|null) }
export function createApp({ password, origins, store, now = Date.now, fetchImpl = fetch }) {
  const app = express();
  const sessions = new Map();
  let fails = [];
  app.set('trust proxy', 1);
  // Public: websites look up their own server address here. Addresses only, never keys.
  let cache = null;
  app.get('/api/site-url/:site', async (req, res) => {
    res.set('Access-Control-Allow-Origin', '*');
    try {
      if (!cache || now() - cache.t > 60e3) cache = { t: now(), list: await sites() };
      res.json({ url: cache.list.find((x) => x.site === req.params.site)?.url || '' });
    } catch {
      res.status(500).json({ error: 'Could not reach the database.' });
    }
  });

  app.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    const o = req.headers.origin;
    if (o && origins.includes(o)) {
      res.set({ 'Access-Control-Allow-Origin': o, Vary: 'Origin',
        'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Allow-Methods': 'GET, POST' });
    }
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
  });
  app.use(express.json({ limit: '10kb' }));

  app.get('/health', (req, res) => res.json({ ok: true }));

  app.post('/api/login', (req, res) => {
    if (!password) return res.status(503).json({ error: 'ADMIN_PASSWORD is not set on the server.' });
    const t = now();
    fails = fails.filter((f) => t - f.t < 3600e3);
    const mine = fails.filter((f) => f.ip === req.ip && t - f.t < 15 * 60e3).length;
    if (mine >= 5 || fails.length >= 20) return res.status(429).json({ error: 'Too many tries. Wait and try again.' });
    if (!crypto.timingSafeEqual(hash(req.body?.password ?? ''), hash(password))) {
      fails.push({ ip: req.ip, t });
      return res.status(401).json({ error: 'Wrong password.' });
    }
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, t + SESSION_MS);
    res.json({ token });
  });

  const auth = (req, res, next) => {
    const token = (req.headers.authorization || '').replace(/^Bearer /, '');
    if (!(sessions.get(token) > now())) return res.status(401).json({ error: 'Sign in again.' });
    next();
  };

  // Keys are write-only: only status and the last 4 characters ever leave the server.
  const status = async () => {
    const ids = [...new Set([...Object.keys(SITES), ...(await store.list()).filter((s) => SITE_RE.test(s))])];
    const rows = await Promise.all(ids.map(async (site) => {
      const saved = await store.get(site);
      const names = [...new Set([...(SITES[site] || []), ...Object.keys(saved).filter((n) => NAME_RE.test(n))])];
      return [site, names.map((name) => {
        const e = saved[name];
        return { name, set: !!e, last4: e && e.value.length >= 12 ? e.value.slice(-4) : '', updatedAt: e?.updatedAt ?? null };
      })];
    }));
    return Object.fromEntries(rows.filter(([, names]) => names.length));
  };
  const wrap = (fn) => (req, res) => fn(req, res).catch((err) => {
    console.error('Store error:', err.code || err.name);
    res.status(500).json({ error: 'Could not reach the database.' });
  });

  app.get('/api/keys', auth, wrap(async (req, res) => res.json(await status())));

  app.post('/api/keys', auth, wrap(async (req, res) => {
    const { site, name, value, remove } = req.body || {};
    if (typeof site !== 'string' || typeof name !== 'string' || !SITE_RE.test(site) || !NAME_RE.test(name)) {
      return res.status(400).json({ error: 'Site must start with "make". Key name must end in _KEY, _KEY_ID, _SECRET or _TOKEN.' });
    }
    const v = typeof value === 'string' ? value.trim() : '';
    if (!remove && (!v || v.length > 500 || /\s/.test(v))) return res.status(400).json({ error: 'Enter a key without spaces.' });
    await store.set(site, name, remove ? null : { value: v, updatedAt: new Date(now()).toISOString() });
    res.json(await status());
  }));

  const urlFor = async (site) => (await store.get(site))._url?.value || URLS[site] || '';
  const sites = async () => {
    const ids = [...new Set([...Object.keys(URLS), ...(await store.list()).filter((s) => SITE_RE.test(s) && s !== 'makecompress')])];
    return Promise.all(ids.map(async (site) => ({ site, url: await urlFor(site) })));
  };

  app.get('/api/sites', auth, wrap(async (req, res) => res.json(await sites())));

  app.post('/api/url', auth, wrap(async (req, res) => {
    // Websites send sign-in tokens to these addresses, so a guessable password must not change them.
    if (password.length < 12) return res.status(403).json({ error: 'Set an ADMIN_PASSWORD of 12+ characters in Render first.' });
    const { site, url } = req.body || {};
    let u;
    try { u = new URL(url); } catch { u = null; }
    if (typeof site !== 'string' || !SITE_RE.test(site) || u?.protocol !== 'https:' || u.port || !HOST_RE.test(u.hostname)) {
      return res.status(400).json({ error: 'Use an https://make….onrender.com or https://make….web.app address.' });
    }
    await store.set(site, '_url', { value: u.origin, updatedAt: new Date(now()).toISOString() });
    cache = null;
    res.json(await sites());
  }));

  // Asks a site which keys it has loaded. It reports names and sources, never values.
  app.post('/api/ping', auth, wrap(async (req, res) => {
    const site = req.body?.site;
    if (typeof site !== 'string' || !SITE_RE.test(site)) return res.status(400).json({ error: 'Unknown site.' });
    const url = await urlFor(site);
    if (!url) return res.status(400).json({ error: 'Save a server address first.' });
    let reply;
    try {
      reply = await fetchImpl(`${url}/api/config-status`, { redirect: 'error', signal: AbortSignal.timeout(75000) });
    } catch {
      return res.json({ state: 'unreachable' });
    }
    const body = await reply.json().catch(() => null);
    if (!reply.ok || !body?.keys || typeof body.keys !== 'object') return res.json({ state: 'not-set-up' });
    const keys = Object.entries(body.keys).filter(([n, v]) => NAME_RE.test(n) && ['portal', 'env', 'missing'].includes(v)).slice(0, 20);
    res.json({ state: 'ok', keys: Object.fromEntries(keys) });
  }));

  return app;
}
