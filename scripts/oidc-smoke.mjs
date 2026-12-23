import http from 'node:http';
import crypto from 'node:crypto';

const BASE = process.env.RUSTDESK_SMOKE_BASE || 'http://127.0.0.1:32114';
const ADMIN_PASSWORD = process.env.RUSTDESK_SMOKE_ADMIN_PASSWORD || 'SmokeAdminPass123';
let passed = 0;
let failed = 0;
function check(name, ok, detail = '') {
  if (ok) { passed++; console.log(`PASS ${name}`); }
  else { failed++; console.log(`FAIL ${name} ${detail}`); }
}
async function api(method, path, { token, body, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h.Authorization = `Bearer ${token}`;
  if (body !== undefined) h['Content-Type'] = 'application/json';
  const resp = await fetch(BASE + path, { method, headers: h, body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await resp.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: resp.status, text, json };
}
function b64u(v) { return Buffer.from(JSON.stringify(v)).toString('base64url'); }

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = publicKey.export({ format: 'jwk' });
const mock = { nonce: '', mode: 'valid', lastGrant: '', userinfoSub: 'oidc-smoke-sub', authorizeHits: 0 };
function signJwt(claims) {
  const head = b64u({ alg: 'RS256', typ: 'JWT', kid: 'smoke-key' });
  const payload = b64u(claims);
  const sig = crypto.sign('RSA-SHA256', Buffer.from(`${head}.${payload}`), privateKey).toString('base64url');
  if (mock.mode === 'bad-signature') return `${head}.${payload}.${sig.slice(0, -4)}AAAA`;
  return `${head}.${payload}.${sig}`;
}
async function readBody(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  const send = (status, obj) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
  const origin = `http://127.0.0.1:${server.address().port}`;
  if (req.method === 'GET' && url.pathname === '/.well-known/openid-configuration') {
    return send(200, { issuer: origin, authorization_endpoint: `${origin}/authorize`, token_endpoint: `${origin}/token`, userinfo_endpoint: `${origin}/userinfo`, jwks_uri: `${origin}/jwks`, response_types_supported: ['code'], subject_types_supported: ['public'], id_token_signing_alg_values_supported: ['RS256'], token_endpoint_auth_methods_supported: ['client_secret_post'] });
  }
  if (req.method === 'GET' && url.pathname === '/jwks') {
    return send(200, { keys: [{ kty: 'RSA', use: 'sig', alg: 'RS256', kid: 'smoke-key', n: jwk.n, e: jwk.e }] });
  }
  if (req.method === 'GET' && url.pathname === '/authorize') {
    mock.authorizeHits++;
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    return res.end('mock authorize');
  }
  if (req.method === 'POST' && url.pathname === '/token') {
    const raw = await readBody(req);
    const form = new URLSearchParams(raw);
    mock.lastGrant = raw;
    if (form.get('grant_type') !== 'authorization_code') return send(400, { error: 'unsupported_grant_type' });
    if (form.get('code') !== 'smoke-code') return send(400, { error: 'invalid_grant' });
    if (form.get('client_id') !== 'rd-client' || form.get('client_secret') !== 'mock-secret') return send(401, { error: 'invalid_client' });
    if (form.get('redirect_uri') !== `${BASE}/api/oidc/callback`) return send(400, { error: 'invalid_redirect_uri' });
    const now = Math.floor(Date.now() / 1000);
    const claims = { iss: origin, sub: 'oidc-smoke-sub', aud: 'rd-client', exp: now + 300, iat: now, nonce: mock.nonce, email: 'oidc-smoke@example.com', email_verified: true, preferred_username: 'oidcsmoke', name: 'OIDC Smoke' };
    if (mock.mode === 'missing-nonce') delete claims.nonce;
    if (mock.mode === 'expired') claims.exp = now - 3600;
    if (mock.mode === 'wrong-nonce') claims.nonce = 'not-the-nonce';
    if (mock.mode === 'wrong-aud') claims.aud = 'other-client';
    return send(200, { access_token: 'mock-access', token_type: 'Bearer', expires_in: 300, id_token: signJwt(claims) });
  }
  if (req.method === 'GET' && url.pathname === '/userinfo') {
    if (req.headers.authorization !== 'Bearer mock-access') return send(401, { error: 'invalid_token' });
    return send(200, { sub: mock.userinfoSub, email: 'oidc-smoke@example.com', email_verified: true, preferred_username: 'oidcsmoke', name: 'OIDC Smoke' });
  }
  return send(404, { error: 'not_found' });
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const origin = `http://127.0.0.1:${server.address().port}`;

async function startLogin() {
  const r = await api('POST', '/api/oidc/auth', { body: { op: 'oidc/mock', id: 'oidc-smoke-device', uuid: 'oidc-smoke-uuid', apiDomain: BASE } });
  if (!r.json?.url) return { error: r.text, json: r.json };
  const u = new URL(r.json.url);
  mock.nonce = u.searchParams.get('nonce') || '';
  return { state: u.searchParams.get('state') || '', code: r.json.code || '', nonce: mock.nonce, url: r.json.url, redirect: u.searchParams.get('redirect_uri') || '' };
}
async function callback(s) {
  const resp = await fetch(`${BASE}/api/oidc/callback?code=smoke-code&state=${encodeURIComponent(s.state)}`);
  return { status: resp.status, text: await resp.text() };
}
async function query(s, uuid = 'oidc-smoke-uuid') {
  return api('GET', `/api/oidc/auth-query?code=${encodeURIComponent(s.code)}&id=oidc-smoke-device&uuid=${uuid}`);
}

const login = await api('POST', '/api/admin/login', { body: { username: 'admin', password: ADMIN_PASSWORD } });
const adminToken = login.json?.access_token || login.json?.token || '';
check('admin login', !!adminToken, login.text.slice(0, 200));
const before = await api('GET', '/api/admin/settings', { token: adminToken });
const priorOidc = before.json?.oidc_providers || [];
const provider = { name: 'mock', display_name: 'Mock OIDC', enabled: true, issuer: origin, client_id: 'rd-client', client_secret: 'mock-secret', scopes: 'openid profile email' };
const setRes = await api('PUT', '/api/admin/settings', { token: adminToken, body: { oidc_providers: [provider] } });
check('configure mock OIDC provider', setRes.status === 200, setRes.text.slice(0, 200));
const opts = await api('GET', '/api/login-options');
check('login-options lists oidc/mock', Array.isArray(opts.json) && opts.json.includes('oidc/mock'), opts.text.slice(0, 200));

let s = await startLogin();
check('auth start returns url with state/nonce and callback redirect', !!s.state && !!s.nonce && s.redirect === `${BASE}/api/oidc/callback`, JSON.stringify(s).slice(0, 300));
let cb = await callback(s);
check('callback completes OIDC login', cb.status === 200 && cb.text.includes('登录成功'), `status=${cb.status}`);
check('token request uses client_secret and redirect_uri', mock.lastGrant.includes('client_secret=mock-secret') && mock.lastGrant.includes('redirect_uri='), mock.lastGrant.slice(0, 200));
let qWrong = await query(s, 'wrong-uuid');
let wrongBody = qWrong.json && typeof qWrong.json.body === 'string' ? JSON.parse(qWrong.json.body) : null;
check('auth-query rejects mismatched device uuid', !!wrongBody?.error, qWrong.text.slice(0, 200));
let q = await query(s);
let body = q.json && typeof q.json.body === 'string' ? JSON.parse(q.json.body) : null;
check('auth-query returns access token', body?.type === 'access_token' && !!body.access_token, q.text.slice(0, 300));
const cu = await api('POST', '/api/currentUser', { token: body?.access_token, body: {} });
check('OIDC user can call currentUser', cu.status === 200 && cu.json?.name === 'oidcsmoke', cu.text.slice(0, 300));
let q2 = await query(s);
let body2 = q2.json && typeof q2.json.body === 'string' ? JSON.parse(q2.json.body) : null;
check('auth-query state can only be consumed once', (body2?.error || '').includes('No authed oidc is found'), q2.text.slice(0, 200));

async function expectReject(name, mode, expectText = '') {
  mock.mode = mode;
  const st = await startLogin();
  const r = await callback(st);
  mock.mode = 'valid';
  check(name, r.status === 400 && (!expectText || r.text.includes(expectText)), `status=${r.status}`);
}
await expectReject('callback rejects tampered ID token signature', 'bad-signature', 'signature verification failed');
await expectReject('callback rejects missing nonce claim', 'missing-nonce', 'missing nonce');
await expectReject('callback rejects wrong nonce', 'wrong-nonce', 'nonce mismatch');
await expectReject('callback rejects expired ID token', 'expired', 'expired');
await expectReject('callback rejects wrong audience', 'wrong-aud', 'audience mismatch');
mock.userinfoSub = 'different-sub';
s = await startLogin();
cb = await callback(s);
check('callback rejects userinfo subject mismatch', cb.status === 400, `status=${cb.status}`);
mock.userinfoSub = 'oidc-smoke-sub';
cb = await callback({ state: 'unknown-state' });
check('callback rejects unknown state', cb.status === 400, `status=${cb.status}`);
await api('PUT', '/api/admin/settings', { token: adminToken, body: { oidc_providers: [{ ...provider, enabled: false }] } });
const optsOff = await api('GET', '/api/login-options');
check('disabled provider is not offered', Array.isArray(optsOff.json) && !optsOff.json.includes('oidc/mock'), optsOff.text.slice(0, 200));
const authOff = await api('POST', '/api/oidc/auth', { body: { op: 'oidc/mock' } });
check('auth start rejects disabled provider', typeof authOff.json?.error === 'string', authOff.text.slice(0, 200));
await api('PUT', '/api/admin/settings', { token: adminToken, body: { oidc_providers: priorOidc } });

server.close();
console.log(`RESULT passed=${passed} failed=${failed}`);
process.exit(failed ? 1 : 0);