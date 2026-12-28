import express from 'express';
import crypto from 'node:crypto';

// Only these names can be written. Endpoints and bucket names stay in each server's env.
export const SITES = {
  makeqr: ['GEMINI_API_KEY', 'SAFE_BROWSING_API_KEY'],
  makeai: ['GEMINI_API_KEY'],
  maketransfer: ['R2_ACCESS_KEY_ID', 'R2_SECRET_ACCESS_KEY', 'VIRUSTOTAL_API_KEY'],
};
const SESSION_MS = 30 * 60e3;
const hash = (s) => crypto.createHash('sha256').update(String(s)).digest();

// store: { get(site) -> {NAME: {value, updatedAt}}, set(site, name, entry|null) }
export function createApp({ password, origins, store, now = Date.now }) {
  const app = express();
  const sessions = new Map();
  let fails = [];
  app.set('trust proxy', 1);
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
  const status = async () => Object.fromEntries(await Promise.all(Object.entries(SITES).map(async ([site, names]) => {
    const saved = await store.get(site);
    return [site, names.map((name) => {
      const e = saved[name];
      return { name, set: !!e, last4: e && e.value.length >= 12 ? e.value.slice(-4) : '', updatedAt: e?.updatedAt ?? null };
    })];
  })));
  const wrap = (fn) => (req, res) => fn(req, res).catch((err) => {
    console.error('Store error:', err.code || err.name);
    res.status(500).json({ error: 'Could not reach the database.' });
  });

  app.get('/api/keys', auth, wrap(async (req, res) => res.json(await status())));

  app.post('/api/keys', auth, wrap(async (req, res) => {
    const { site, name, value, remove } = req.body || {};
    if (!Object.hasOwn(SITES, site) || !SITES[site].includes(name)) return res.status(400).json({ error: 'Unknown key.' });
    const v = typeof value === 'string' ? value.trim() : '';
    if (!remove && (!v || v.length > 500 || /\s/.test(v))) return res.status(400).json({ error: 'Enter a key without spaces.' });
    await store.set(site, name, remove ? null : { value: v, updatedAt: new Date(now()).toISOString() });
    res.json(await status());
  }));

  return app;
}
