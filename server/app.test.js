import test from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from './app.js';

test('login, write-only keys, lockout', async () => {
  const data = {};
  const store = {
    list: async () => Object.keys(data),
    get: async (s) => data[s] || {},
    set: async (s, n, e) => { data[s] = { ...data[s] }; if (e) data[s][n] = e; else delete data[s][n]; },
  };
  const srv = createApp({ password: 'test-password', origins: [], store }).listen(0);
  const url = `http://127.0.0.1:${srv.address().port}`;
  const post = (p, body, token) => fetch(url + p, { method: 'POST', body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` } });
  try {
    assert.equal((await fetch(url + '/api/keys')).status, 401);
    const { token } = await (await post('/api/login', { password: 'test-password' })).json();
    const saved = await (await post('/api/keys', { site: 'makeai', name: 'GEMINI_API_KEY', value: 'secret-value-1234' }, token)).text();
    assert.ok(saved.includes('1234') && !saved.includes('secret-value'));
    assert.equal((await post('/api/keys', { site: '__proto__', name: 'x', value: 'y' }, token)).status, 400);
    assert.equal((await post('/api/keys', { site: 'pagecraft', name: 'GEMINI_API_KEY', value: 'y' }, token)).status, 400);
    assert.equal((await post('/api/keys', { site: 'makeai', name: 'R2_ENDPOINT', value: 'y' }, token)).status, 400);
    const added = await (await post('/api/keys', { site: 'makenew', name: 'NEW_API_KEY', value: 'y' }, token)).json();
    assert.equal(added.makenew[0].name, 'NEW_API_KEY');
    await post('/api/keys', { site: 'makeai', name: 'GEMINI_API_KEY', remove: true }, token);
    assert.equal(data.makeai.GEMINI_API_KEY, undefined);
    for (let i = 0; i < 5; i++) assert.equal((await post('/api/login', { password: 'no' })).status, 401);
    assert.equal((await post('/api/login', { password: 'test-password' })).status, 429);
  } finally { srv.close(); }
});

test('website address and key check', async () => {
  const data = {}, asked = [];
  const store = { list: async () => Object.keys(data), get: async (s) => data[s] || {}, set: async (s, n, e) => { data[s] = { ...data[s], [n]: e }; } };
  const fetchImpl = async (u) => { asked.push(u); return Response.json({ keys: { GEMINI_API_KEY: 'portal', OTHER_KEY: 'leaked-value' } }); };
  const srv = createApp({ password: 'test-password', origins: [], store, fetchImpl }).listen(0);
  const url = `http://127.0.0.1:${srv.address().port}`;
  const post = (p, body, token) => fetch(url + p, { method: 'POST', body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` } });
  try {
    assert.equal((await post('/api/ping', { site: 'makeai' })).status, 401);
    const { token } = await (await post('/api/login', { password: 'test-password' })).json();
    for (const bad of ['http://makeai-api.onrender.com', 'https://evil.com', 'https://makeai.onrender.com.evil.com', 'https://127.0.0.1']) {
      assert.equal((await post('/api/url', { site: 'makeai', url: bad }, token)).status, 400, bad);
    }
    await post('/api/url', { site: 'makeai', url: 'https://makeai-two.onrender.com/path' }, token);
    const res = await (await post('/api/ping', { site: 'makeai' }, token)).json();
    assert.deepEqual(res, { state: 'ok', keys: { GEMINI_API_KEY: 'portal' } });
    assert.deepEqual(asked, ['https://makeai-two.onrender.com/api/config-status']);
  } finally { srv.close(); }
});

test('public address lookup, and short passwords cannot change addresses', async () => {
  const store = { list: async () => [], get: async () => ({}), set: async () => assert.fail('must not save') };
  const srv = createApp({ password: 'short', origins: [], store }).listen(0);
  const base = `http://127.0.0.1:${srv.address().port}`;
  const post = (p, body, t) => fetch(base + p, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${t}` }, body: JSON.stringify(body) });
  try {
    const r = await fetch(`${base}/api/site-url/makeai`);
    assert.equal(r.headers.get('access-control-allow-origin'), '*');
    assert.deepEqual(await r.json(), { url: 'https://makeai-api.onrender.com' });
    const { token } = await (await post('/api/login', { password: 'short' })).json();
    assert.equal((await post('/api/url', { site: 'makeai', url: 'https://makeai-two.onrender.com' }, token)).status, 403);
  } finally { srv.close(); }
});
