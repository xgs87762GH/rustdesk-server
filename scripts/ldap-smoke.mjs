import net from 'node:net';

const BASE = process.env.RUSTDESK_SMOKE_BASE || 'http://127.0.0.1:32114';
const ADMIN_PASSWORD = process.env.RUSTDESK_SMOKE_ADMIN_PASSWORD || 'SmokeAdminPass123';
let passed = 0;
let failed = 0;
function check(name, ok, detail = '') {
  if (ok) { passed++; console.log(`PASS ${name}`); }
  else { failed++; console.log(`FAIL ${name} ${detail}`); }
}
async function api(method, path, { token, body } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const resp = await fetch(BASE + path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await resp.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: resp.status, text, json };
}

function encLen(n) {
  if (n < 128) return Buffer.from([n]);
  const bytes = [];
  let v = n;
  while (v > 0) { bytes.unshift(v & 0xff); v = Math.floor(v / 256); }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function tlv(tag, content) {
  const body = Buffer.isBuffer(content) ? content : Buffer.from(content);
  return Buffer.concat([Buffer.from([tag]), encLen(body.length), body]);
}
function oct(v) {
  return tlv(0x04, Buffer.isBuffer(v) ? v : Buffer.from(String(v), 'utf8'));
}
function intEnc(n) {
  const bytes = [];
  let v = n;
  do { bytes.unshift(v & 0xff); v = Math.floor(v / 256); } while (v > 0);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return tlv(0x02, Buffer.from(bytes));
}
function enumEnc(n) { return tlv(0x0a, Buffer.from([n])); }
function readTlv(buf, offset) {
  if (offset + 2 > buf.length) return null;
  const tag = buf[offset++];
  let len = buf[offset++];
  if (len & 0x80) {
    const count = len & 0x7f;
    if (count === 0 || count > 4 || offset + count > buf.length) return null;
    len = 0;
    for (let i = 0; i < count; i++) len = len * 256 + buf[offset++];
  }
  if (offset + len > buf.length) return null;
  return { tag, value: buf.subarray(offset, offset + len), next: offset + len };
}
function elements(buf) {
  const out = [];
  let p = 0;
  while (p < buf.length) {
    const t = readTlv(buf, p);
    if (!t) break;
    out.push({ tag: t.tag, value: t.value });
    p = t.next;
  }
  return out;
}
function decodeInt(buf) {
  let v = 0;
  for (const b of buf) v = v * 256 + b;
  return v;
}
function ldapMessage(id, op) { return tlv(0x30, Buffer.concat([intEnc(id), op])); }
function ldapResult(tag, code, diagnostic = '') {
  return tlv(tag, Buffer.concat([enumEnc(code), oct(''), oct(diagnostic)]));
}
function bindResponse(id, code = 0, diagnostic = '') {
  return ldapMessage(id, ldapResult(0x61, code, diagnostic));
}
function searchEntry(id, dn, attrs) {
  const list = Object.entries(attrs).map(([name, value]) =>
    tlv(0x30, Buffer.concat([oct(name), tlv(0x31, oct(value))])));
  return ldapMessage(id, tlv(0x64, Buffer.concat([oct(dn), tlv(0x30, Buffer.concat(list))])));
}
function searchDone(id, code = 0, diagnostic = '') {
  return ldapMessage(id, ldapResult(0x65, code, diagnostic));
}
function equalityValue(node) {
  if (node.tag === 0xa3) {
    const parts = elements(node.value);
    return parts.length >= 2 ? parts[1].value.toString('utf8') : undefined;
  }
  if (node.tag === 0xa0 || node.tag === 0xa1 || node.tag === 0xa2) {
    for (const child of elements(node.value)) {
      const v = equalityValue(child);
      if (v !== undefined) return v;
    }
  }
  return undefined;
}

const mock = {
  serviceDn: 'cn=admin,dc=example,dc=com',
  servicePassword: 'service-pass',
  serviceBinds: [],
  userBinds: [],
  searches: 0,
  lastSearchRaw: '',
  lastSearchUsername: '',
};
function searchEntries(username) {
  if (username === 'alice') {
    return [{
      dn: 'uid=alice,ou=people,dc=example,dc=com',
      attrs: { uid: 'alice', sAMAccountName: 'alice', mail: 'alice@example.com', displayName: 'Alice Example', cn: 'Alice Example' },
    }];
  }
  if (username === 'ambiguous') {
    return ['one', 'two'].map((suffix) => ({
      dn: `uid=ambiguous-${suffix},ou=people,dc=example,dc=com`,
      attrs: { uid: 'ambiguous', mail: `${suffix}@example.com`, displayName: 'Ambiguous User' },
    }));
  }
  return [];
}
const ldapServer = net.createServer((socket) => {
  let pending = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    pending = Buffer.concat([pending, chunk]);
    for (;;) {
      const framed = readTlv(pending, 0);
      if (!framed || framed.tag !== 0x30) break;
      const message = pending.subarray(0, framed.next);
      pending = pending.subarray(framed.next);
      handleMessage(socket, message);
    }
  });
  socket.on('error', () => {});
});
function handleMessage(socket, message) {
  const envelope = readTlv(message, 0);
  if (!envelope) return;
  const parts = elements(envelope.value);
  if (parts.length < 2) return;
  const id = decodeInt(parts[0].value);
  const op = parts[1];
  if (op.tag === 0x60) {
    const fields = elements(op.value);
    const name = fields[1]?.value.toString('utf8') || '';
    const password = fields[2]?.tag === 0x80 ? fields[2].value.toString('utf8') : '';
    if (!name) { socket.write(bindResponse(id)); return; }
    if (name === mock.serviceDn) {
      mock.serviceBinds.push({ dn: name, password });
      socket.write(bindResponse(id, password === mock.servicePassword ? 0 : 49, password === mock.servicePassword ? '' : 'invalid service credentials'));
      return;
    }
    mock.userBinds.push({ dn: name, password });
    const ok = name === 'uid=alice,ou=people,dc=example,dc=com' && password === 'ldap-pass';
    socket.write(bindResponse(id, ok ? 0 : 49, ok ? '' : 'invalid credentials'));
    return;
  }
  if (op.tag === 0x63) {
    mock.searches++;
    mock.lastSearchRaw = message.toString('latin1');
    const fields = elements(op.value);
    const filter = fields[6];
    const username = filter ? equalityValue(filter) : undefined;
    mock.lastSearchUsername = username;
    for (const entry of searchEntries(username)) {
      socket.write(searchEntry(id, entry.dn, entry.attrs));
    }
    socket.write(searchDone(id));
    return;
  }
  if (op.tag === 0x62) {
    socket.end();
  }
}

await new Promise((resolve) => ldapServer.listen(0, '127.0.0.1', resolve));
const ldapPort = ldapServer.address().port;

try {
  const login = await api('POST', '/api/admin/login', { body: { username: 'admin', password: ADMIN_PASSWORD } });
  const adminToken = login.json?.access_token || login.json?.token || '';
  check('admin login', !!adminToken, login.text.slice(0, 200));
  const before = await api('GET', '/api/admin/settings', { token: adminToken });
  const priorLdap = before.json?.ldap || {};
  const config = {
    enabled: true,
    host: '127.0.0.1',
    port: ldapPort,
    bind_dn: mock.serviceDn,
    bind_password: mock.servicePassword,
    base_dn: 'ou=people,dc=example,dc=com',
    user_filter: '(uid={0})',
    use_tls: false,
    starttls: false,
  };
  const setRes = await api('PUT', '/api/admin/settings', { token: adminToken, body: { ldap: config } });
  check('configure mock LDAP', setRes.status === 200 && setRes.json?.ldap?.enabled === true, setRes.text.slice(0, 300));
  check('invalid LDAP config rejected', (await api('PUT', '/api/admin/settings', { token: adminToken, body: { ldap: 'invalid' } })).status === 400);

  const ok = await api('POST', '/api/login', { body: { username: 'alice', password: 'ldap-pass', id: 'ldap-smoke-device', uuid: 'ldap-smoke-uuid' } });
  check('LDAP login succeeds and returns access token', ok.status === 200 && ok.json?.type === 'access_token' && !!ok.json?.access_token, ok.text.slice(0, 300));
  check('service account bind used configured credentials', mock.serviceBinds.some((b) => b.dn === mock.serviceDn && b.password === mock.servicePassword), JSON.stringify(mock.serviceBinds));
  check('search was executed', mock.searches > 0, `searches=${mock.searches}`);
  check('user bind uses returned DN and supplied password', mock.userBinds.some((b) => b.dn === 'uid=alice,ou=people,dc=example,dc=com' && b.password === 'ldap-pass'), JSON.stringify(mock.userBinds));
  const me = await api('POST', '/api/currentUser', { token: ok.json?.access_token, body: {} });
  check('LDAP user auto-provisioned as alice', me.status === 200 && me.json?.name === 'alice', me.text.slice(0, 300));

  const bad = await api('POST', '/api/login', { body: { username: 'alice', password: 'wrong-pass', id: 'ldap-smoke-device', uuid: 'ldap-smoke-uuid' } });
  check('wrong LDAP password rejected', bad.status === 401 && !bad.json?.access_token, `status=${bad.status} body=${bad.text.slice(0, 200)}`);
  check('wrong password reached user bind and was rejected', mock.userBinds.some((b) => b.password === 'wrong-pass'), JSON.stringify(mock.userBinds));
  const unknown = await api('POST', '/api/login', { body: { username: 'nobody', password: 'ldap-pass' } });
  check('unknown LDAP user rejected', unknown.status === 401, `status=${unknown.status}`);
  const ambiguous = await api('POST', '/api/login', { body: { username: 'ambiguous', password: 'ldap-pass' } });
  check('LDAP search with multiple entries rejected', ambiguous.status === 401, `status=${ambiguous.status}`);

  const injection = await api('POST', '/api/login', { body: { username: 'alice)(uid=*', password: 'ldap-pass' } });
  check('LDAP filter injection stays one literal value and is rejected', injection.status === 401 && mock.lastSearchUsername === 'alice)(uid=*', `status=${injection.status} username=${JSON.stringify(mock.lastSearchUsername)}`);

  const restore = await api('PUT', '/api/admin/settings', { token: adminToken, body: { ldap: priorLdap } });
  check('restore LDAP settings', restore.status === 200, restore.text.slice(0, 200));
  const after = await api('POST', '/api/login', { body: { username: 'alice', password: 'ldap-pass' } });
  check('LDAP login disabled after restore', after.status === 401, `status=${after.status}`);
} finally {
  ldapServer.close();
  console.log(`RESULT passed=${passed} failed=${failed}`);
  process.exit(failed === 0 ? 0 : 1);
}
