import crypto from 'node:crypto';

const BASE = process.env.RUSTDESK_SMOKE_BASE || 'http://127.0.0.1:32114';
const ADMIN_PASSWORD = process.env.RUSTDESK_SMOKE_ADMIN_PASSWORD || 'SmokeAdminPass123';
let passed = 0;
let failed = 0;
function check(name, ok, detail = '') {
  if (ok) { passed++; console.log(`PASS ${name}`); }
  else { failed++; console.log(`FAIL ${name} ${detail}`); }
}
async function api(method, path, { token, body } = {}) {
  const h = {};
  if (token) h.Authorization = `Bearer ${token}`;
  if (body !== undefined) h['Content-Type'] = 'application/json';
  const resp = await fetch(BASE + path, { method, headers: h, body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await resp.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: resp.status, text, json };
}
function totp(secret) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const c of secret.replace(/=+$/g, '').toUpperCase()) {
    const idx = alphabet.indexOf(c);
    if (idx < 0) throw new Error('invalid base32');
    bits += idx.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  const counter = Math.floor(Date.now() / 1000 / 30);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 4294967296), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const h = crypto.createHmac('sha1', Buffer.from(bytes)).update(buf).digest();
  const off = h[h.length - 1] & 0x0f;
  const code = (((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3]) % 1000000;
  return String(code).padStart(6, '0');
}

const admin = await api('POST', '/api/admin/login', { body: { username: 'admin', password: ADMIN_PASSWORD } });
const adminToken = admin.json?.access_token || admin.json?.token || '';
check('admin login', !!adminToken, admin.text.slice(0, 200));

let secret = '';
try {
  const setup = await api('POST', '/api/admin/me/2fa/setup', { token: adminToken });
  secret = setup.json?.secret || '';
  check('admin 2FA setup returns secret', setup.status === 200 && secret.length > 10, setup.text.slice(0, 200));
  const badEnable = await api('POST', '/api/admin/me/2fa/enable', { token: adminToken, body: { code: '000000' } });
  check('admin 2FA enable rejects wrong code', badEnable.status === 400, `status=${badEnable.status}`);
  const enable = await api('POST', '/api/admin/me/2fa/enable', { token: adminToken, body: { code: totp(secret) } });
  check('admin 2FA enable accepts valid code', enable.status === 200, enable.text.slice(0, 200));

  const first = await api('POST', '/api/login', { body: { username: 'admin', password: ADMIN_PASSWORD, id: 'client-totp-device', uuid: 'client-totp-uuid' } });
  check('client password login returns TOTP challenge', first.status === 200 && first.json?.type === 'email_check' && first.json?.tfa_type === 'tfa_check' && !!first.json?.secret && first.json?.access_token === undefined, first.text.slice(0, 250));
  const tfaSecret = first.json?.secret || '';
  const badTfa = await api('POST', '/api/login', { body: { secret: tfaSecret, tfaCode: '000000', id: 'client-totp-device', uuid: 'client-totp-uuid' } });
  check('client TOTP login rejects wrong code', badTfa.status === 401, `status=${badTfa.status}`);
  const goodTfa = await api('POST', '/api/login', { body: { secret: tfaSecret, tfaCode: totp(secret), id: 'client-totp-device', uuid: 'client-totp-uuid' } });
  const accessToken = goodTfa.json?.access_token || '';
  check('client TOTP login returns access token and user', goodTfa.status === 200 && goodTfa.json?.type === 'access_token' && !!accessToken && goodTfa.json?.user?.name === 'admin', goodTfa.text.slice(0, 250));
  const me = await api('POST', '/api/currentUser', { token: accessToken, body: { id: 'client-totp-device', uuid: 'client-totp-uuid' } });
  check('client TOTP access token works on currentUser', me.status === 200 && me.json?.name === 'admin', me.text.slice(0, 250));
  const tfaAsAccess = await api('POST', '/api/currentUser', { token: tfaSecret, body: {} });
  check('TOTP temporary token is rejected as access token', tfaAsAccess.status === 401, `status=${tfaAsAccess.status}`);
} finally {
  if (secret) {
    const off = await api('POST', '/api/admin/me/2fa/disable', { token: adminToken, body: { password: ADMIN_PASSWORD } });
    check('admin 2FA disable with password', off.status === 200, off.text.slice(0, 200));
  }
}

const afterOff = await api('POST', '/api/login', { body: { username: 'admin', password: ADMIN_PASSWORD, id: 'client-totp-device', uuid: 'client-totp-uuid' } });
check('client login returns access token when 2FA is off', afterOff.status === 200 && afterOff.json?.type === 'access_token' && !!afterOff.json?.access_token, afterOff.text.slice(0, 250));

const suffix = Date.now().toString(36);
const userName = `throttle_${suffix}`;
const userPass = 'ThrottlePass123!';
const created = await api('POST', '/api/admin/users', { token: adminToken, body: { name: userName, password: userPass, display_name: 'Throttle Smoke' } });
const userId = created.json?.id;
check('admin creates throttle test user', created.status === 200 && !!userId, created.text.slice(0, 250));
check('user payload hides password hash', !created.text.includes('password_hash') && !created.text.includes('totp_secret'), created.text.slice(0, 200));
const okLogin = await api('POST', '/api/login', { body: { username: userName, password: userPass } });
check('new user can log in', okLogin.status === 200 && okLogin.json?.type === 'access_token', okLogin.text.slice(0, 200));
let lastWrong = null;
for (let i = 0; i < 5; i++) lastWrong = await api('POST', '/api/login', { body: { username: userName, password: 'wrong-password' } });
check('wrong password attempts return 401', lastWrong?.status === 401, `status=${lastWrong?.status}`);
const throttled = await api('POST', '/api/login', { body: { username: userName, password: userPass } });
check('sixth login attempt is rate limited', throttled.status === 429, `status=${throttled.status} ${throttled.text.slice(0, 150)}`);

const disabledUser = `disabled_${suffix}`;
const created2 = await api('POST', '/api/admin/users', { token: adminToken, body: { name: disabledUser, password: userPass } });
const userId2 = created2.json?.id;
const upd = await api('PUT', `/api/admin/users/${userId2}`, { token: adminToken, body: { status: 0 } });
check('admin disables test user', upd.status === 200, upd.text.slice(0, 200));
const disabledLogin = await api('POST', '/api/login', { body: { username: disabledUser, password: userPass } });
check('disabled user login is rejected with 403', disabledLogin.status === 403, `status=${disabledLogin.status}`);
if (userId) await api('DELETE', `/api/admin/users/${userId}`, { token: adminToken });
if (userId2) await api('DELETE', `/api/admin/users/${userId2}`, { token: adminToken });
const afterDelete = await api('POST', '/api/login', { body: { username: userName, password: userPass } });
check('deleted user can no longer log in (throttle may still answer 429)', afterDelete.status === 401 || afterDelete.status === 429, `status=${afterDelete.status}`);

const totpUser = `totpuser_${suffix}`;
const createdTotp = await api('POST', '/api/admin/users', { token: adminToken, body: { name: totpUser, password: userPass } });
const totpUserId = createdTotp.json?.id;
check('admin creates user for 2FA management tests', createdTotp.status === 200 && !!totpUserId, createdTotp.text.slice(0, 200));
try {
  const setupUser = await api('POST', `/api/admin/users/${totpUserId}/2fa/setup`, { token: adminToken });
  const userSecret = setupUser.json?.secret || '';
  check('admin user 2FA setup returns secret and otpauth url', setupUser.status === 200 && userSecret.length > 10 && String(setupUser.json?.otpauth_url || '').startsWith('otpauth://'), setupUser.text.slice(0, 200));
  const badUserEnable = await api('POST', `/api/admin/users/${totpUserId}/2fa/enable`, { token: adminToken, body: { code: '000000' } });
  check('admin user 2FA enable rejects wrong code', badUserEnable.status === 400, `status=${badUserEnable.status}`);
  const userEnable = await api('POST', `/api/admin/users/${totpUserId}/2fa/enable`, { token: adminToken, body: { code: totp(userSecret) } });
  check('admin user 2FA enable accepts valid code', userEnable.status === 200, userEnable.text.slice(0, 200));
  const userChallenge = await api('POST', '/api/login', { body: { username: totpUser, password: userPass, id: 'client-totp-user-device', uuid: 'client-totp-user-uuid' } });
  check('user with admin-enabled 2FA receives TOTP challenge', userChallenge.status === 200 && userChallenge.json?.type === 'email_check' && userChallenge.json?.tfa_type === 'tfa_check' && !!userChallenge.json?.secret && !userChallenge.json?.access_token, userChallenge.text.slice(0, 250));
  const userTfaSecret = userChallenge.json?.secret || '';
  const userBadTfa = await api('POST', '/api/login', { body: { secret: userTfaSecret, tfaCode: '000000', id: 'client-totp-user-device', uuid: 'client-totp-user-uuid' } });
  check('user TOTP login rejects wrong code', userBadTfa.status === 401, `status=${userBadTfa.status}`);
  const userGoodTfa = await api('POST', '/api/login', { body: { secret: userTfaSecret, tfaCode: totp(userSecret), id: 'client-totp-user-device', uuid: 'client-totp-user-uuid' } });
  check('user TOTP login returns access token', userGoodTfa.status === 200 && userGoodTfa.json?.type === 'access_token' && !!userGoodTfa.json?.access_token, userGoodTfa.text.slice(0, 250));
} finally {
  if (totpUserId) await api('DELETE', `/api/admin/users/${totpUserId}`, { token: adminToken });
}

console.log(`RESULT passed=${passed} failed=${failed}`);
process.exit(failed ? 1 : 0);
