'use strict';
// Browser smoke test for the embedded RustDesk web console.
// Usage: node scripts/console-smoke.mjs <baseUrl> <adminPassword> [screenshotDir]
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const baseUrl = process.argv[2] || 'http://127.0.0.1:32114';
const password = process.argv[3] || 'SmokeAdminPass123';
const shotDir = process.argv[4] || '';
const candidates = [
  process.env.CHROME_PATH,
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
].filter(Boolean);
const chromePath = candidates.find((p) => existsSync(p));
if (!chromePath) { console.error('No Chrome/Edge found'); process.exit(2); }
const port = 9333 + Math.floor(Math.random() * 400);
const profile = mkdtempSync(join(tmpdir(), 'rd-console-smoke-'));
const chrome = spawn(chromePath, [
  '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
  '--remote-debugging-port=' + port, '--user-data-dir=' + profile, '--window-size=1440,1000', 'about:blank',
], { stdio: 'ignore' });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitJson(url, tries = 60) {
  for (let i = 0; i < tries; i++) {
    try { const r = await fetch(url); if (r.ok) return await r.json(); } catch (e) {}
    await sleep(250);
  }
  throw new Error('timeout waiting for ' + url);
}
let ws; let seq = 0; const pending = new Map();
function send(method, params) {
  return new Promise((resolve, reject) => {
    const id = ++seq; pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params: params || {} }));
  });
}
async function evaluate(expression, awaitPromise = true) {
  const r = await send('Runtime.evaluate', { expression, awaitPromise, returnByValue: true });
  if (r.exceptionDetails) throw new Error('evaluate failed: ' + JSON.stringify(r.exceptionDetails.exception || r.exceptionDetails));
  return r.result ? r.result.value : undefined;
}
async function screenshot(name) {
  if (!shotDir) return;
  const r = await send('Page.captureScreenshot', { format: 'png' });
  writeFileSync(join(shotDir, name), Buffer.from(r.data, 'base64'));
}
let passed = 0; let failed = 0;
function check(name, ok, detail) {
  if (ok) { passed++; console.log('PASS ' + name); }
  else { failed++; console.log('FAIL ' + name + (detail ? ': ' + detail : '')); }
}
async function waitFor(expr, timeoutMs = 8000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const v = await evaluate('Boolean(' + expr + ')');
    if (v) return true; await sleep(150);
  }
  return false;
}
try {
  await waitJson('http://127.0.0.1:' + port + '/json/version');
  const targetRes = await fetch('http://127.0.0.1:' + port + '/json/new?url=about:blank', { method: 'PUT' });
  const target = await targetRes.json();
  ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) { const p = pending.get(m.id); pending.delete(m.id); if (m.error) p.reject(new Error(m.error.message)); else p.resolve(m.result); }
  };
  await send('Page.enable'); await send('Runtime.enable');
  await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
  await send('Page.navigate', { url: baseUrl + '/' });
  check('login form rendered', await waitFor("document.getElementById('login-form')"));
  await screenshot('console-login.png');
  const loginResult = await evaluate(`(async () => {
    document.getElementById('login-user').value = 'admin';
    document.getElementById('login-pass').value = ${JSON.stringify(password)};
    document.getElementById('login-btn').click();
    for (let i = 0; i < 80; i++) {
      if (document.querySelector('.nav button')) return 'ok';
      const err = document.getElementById('login-err');
      if (err && err.textContent) return 'err:' + err.textContent;
      await new Promise(r => setTimeout(r, 100));
    }
    return 'timeout';
  })()`);
  check('admin login through form', loginResult === 'ok', loginResult);
  check('overview cards rendered', await waitFor("document.querySelectorAll('.cards .card').length >= 7"));
  await screenshot('console-overview.png');
  const routes = await evaluate("Array.from(document.querySelectorAll('.nav button')).map(b => b.getAttribute('data-route'))", true);
  check('all navigation entries present', Array.isArray(routes) && routes.length === 11, JSON.stringify(routes));
  for (const route of (routes || [])) {
    const res = await evaluate(`(async () => {
      const btn = document.querySelector('.nav button[data-route=' + JSON.stringify(${JSON.stringify(route)}) + ']');
      btn.click();
      for (let i = 0; i < 100; i++) {
        await new Promise(r => setTimeout(r, 100));
        const view = document.getElementById('view');
        if (view && !view.textContent.includes('加载中') && document.getElementById('page-title').textContent) {
          if (view.textContent.includes('加载失败')) return 'load-failed';
          const toast = document.getElementById('toast');
          if (toast && toast.className.includes('error') && toast.textContent) return 'toast:' + toast.textContent;
          return 'ok|' + document.getElementById('page-title').textContent + '|' + view.textContent.length;
        }
      }
      return 'timeout';
    })()`);
    check('route ' + route, res.startsWith('ok|'), res);
    if (route === 'devices') await screenshot('console-devices.png');
    if (route === 'address-books') await screenshot('console-address-books.png');
  }
  const generatorOk = await evaluate(`(async () => {
    const res = await fetch('/api/admin/client-generator', { headers: { Authorization: 'Bearer ' + localStorage.getItem('rd_admin_token') } });
    const d = await res.json();
    const btn = document.querySelector('.nav button[data-route="client"]');
    btn.click();
    for (let i = 0; i < 100; i++) {
      await new Promise(r => setTimeout(r, 100));
      const filename = document.querySelector('#g-result .pre.mono');
      if (filename && filename.textContent.includes('.exe') && document.getElementById('g-server').value) {
        return res.ok && d.server && d.windows.portable_filename.includes('host=') ? 'ok' : 'invalid-payload';
      }
    }
    return 'timeout';
  })()`);
  check('client generator page renders configuration', generatorOk === 'ok', generatorOk);
  await screenshot('console-client-generator.png');
  const generatorErr = await evaluate(`(async () => {
    const input = document.getElementById('g-server');
    input.value = 'bad host';
    document.getElementById('g-run').click();
    for (let i = 0; i < 50; i++) {
      await new Promise(r => setTimeout(r, 100));
      const t = document.getElementById('toast');
      if (t && t.className.includes('error') && t.textContent) return t.textContent;
    }
    return 'timeout';
  })()`);
  check('client generator rejects invalid host', String(generatorErr).includes('hostname'), generatorErr);
  const logoutOk = await evaluate(`(async () => { document.getElementById('btn-logout').click(); for (let i = 0; i < 50; i++) { await new Promise(r => setTimeout(r, 100)); if (document.getElementById('login-form')) return true; } return false; })()`);
  check('logout returns to login form', logoutOk === true);
  const tokenCleared = await evaluate("localStorage.getItem('rd_admin_token') === null");
  check('logout clears token', tokenCleared === true);
} catch (e) {
  failed++; console.log('FAIL fatal: ' + (e && e.stack || e));
} finally {
  console.log('RESULT passed=' + passed + ' failed=' + failed);
  try { if (ws) ws.close(); } catch (e) {}
  try { chrome.kill(); } catch (e) {}
  process.exit(failed === 0 ? 0 : 1);
}
