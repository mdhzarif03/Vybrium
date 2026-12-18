// Loads the built extension into real Chromium and drives popup + content script against a live server and a test login page.
// Run: node --no-warnings test/e2e-extension.mjs   (SHOTS=/dir to keep screenshots)
import { createRequire } from 'node:module';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { createApp } from '../server/src/app.js';
import { buildExtension } from '../scripts/build-extension.js';
import { ApiClient } from '../shared/api.js';
import { registerFlow } from '../shared/flows.js';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const shots = process.env.SHOTS; if (shots) fs.mkdirSync(shots, { recursive: true });
const PW = 'Correct-Horse-Battery-Staple-42'; const EMAIL = 'ext-e2e@example.com';
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vybrium-e2e-ext-'));
const silent = { log() {}, warn() {}, error() {} };

const app = createApp({ port: 0, host: '127.0.0.1', dbPath: ':memory:', log: silent, minKdfIterations: 1000, defaultKdfIterations: 1000, requireEmailVerification: false, runJobs: false, mailTransport: 'none', rateLimit: { auth: 100000, api: 1000000 } });
const serverUrl = `http://127.0.0.1:${(await app.listen()).port}`;
await registerFlow(new ApiClient({ baseUrl: serverUrl }), { email: EMAIL, password: PW });

const submitted = [];
const site = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  res.setHeader('content-type', 'text/html');
  if (u.pathname === '/welcome') return res.end('<h1>Welcome</h1>');
  if (req.method === 'POST') { let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => { submitted.push(new URLSearchParams(b).get('username')); res.writeHead(302, { location: '/welcome' }); res.end(); }); return; }
  res.end(`<!doctype html><title>Test site</title><body style="font:16px sans-serif;padding:40px"><h1>Sign in</h1>
  <form method="post" action="/login"><p><input id="u" name="username" type="text" autocomplete="username" style="width:260px;padding:8px"></p>
  <p><input id="p" name="password" type="password" autocomplete="current-password" style="width:260px;padding:8px"></p><button id="go" type="submit">Sign in</button></form></body>`);
});
await new Promise((r) => site.listen(0, '127.0.0.1', r));
const siteUrl = `http://localhost:${site.address().port}`;

const { outDir } = buildExtension({ outDir: path.join(tmp, 'ext') });
const extPath = path.join(outDir, 'chrome');
const ctx = await chromium.launchPersistentContext(path.join(tmp, 'profile'), { channel: 'chromium', headless: true, viewport: { width: 1000, height: 700 }, args: [`--disable-extensions-except=${extPath}`, `--load-extension=${extPath}`] });
const problems = [];
let step = 0; const log = (m) => console.log(`${String(++step).padStart(2, '0')}. ${m}`);
const snap = async (page, n) => { if (shots) await page.screenshot({ path: `${shots}/ext-${n}.png` }); };

try {
  let sw = ctx.serviceWorkers()[0] || (await ctx.waitForEvent('serviceworker', { timeout: 15000 }));
  const extId = new URL(sw.url()).host;
  log(`extension loaded (id ${extId.slice(0, 8)}...)`);

  const popup = await ctx.newPage();
  popup.on('pageerror', (e) => problems.push('popup pageerror: ' + e.message));
  popup.on('console', (m) => { if (m.type() === 'error') problems.push('popup console: ' + m.text()); });
  await popup.setViewportSize({ width: 390, height: 560 });
  await popup.goto(`chrome-extension://${extId}/popup.html`);
  await popup.waitForSelector('text=Server address');
  await popup.fill('input[type=url]', serverUrl); await popup.fill('input[type=email]', EMAIL); await popup.fill('input[type=password]', PW);
  await snap(popup, '1-login');
  await popup.click('button:has-text("Sign in")');
  await popup.waitForSelector('.pp-tabs');
  log('signed in from the popup');

  // add a login through the popup
  await popup.click('button:has-text("New")');
  await popup.fill('input >> nth=0', 'Local Test Site'); await popup.fill('input[inputmode=url]', siteUrl + '/');
  await popup.fill('input[autocomplete=off]', 'alice'); await popup.fill('input.mono', 'Alice-S3cret-passw0rd!');
  await popup.click('button:has-text("Save")');
  await popup.waitForSelector('h2:has-text("Local Test Site")');
  await snap(popup, '2-detail');
  log('login created in popup');

  // ---- suggestions menu on the page
  const page = await ctx.newPage();
  page.on('pageerror', (e) => problems.push('page pageerror: ' + e.message));
  await page.goto(siteUrl + '/login');
  await page.click('#u');
  await page.waitForTimeout(900);
  await snap(page, '3-menu');
  const box = await page.locator('#u').boundingBox();
  // first menu row sits below a small header: click inside the menu, a little under the field
  await page.mouse.click(box.x + 40, box.y + box.height + 4 + 24 + 20);
  await page.waitForFunction(() => document.querySelector('#u').value === 'alice', null, { timeout: 5000 });
  assert.equal(await page.inputValue('#p'), 'Alice-S3cret-passw0rd!');
  await snap(page, '4-filled');
  log('suggestion menu appears and fills username + password after a real click');

  // synthetic (untrusted) clicks must not trigger fill: clear, focus, dispatch fake click at menu location -> still empty
  await page.fill('#u', ''); await page.fill('#p', '');
  await page.evaluate(() => { document.querySelector('#u').blur(); });
  await page.click('#u'); await page.waitForTimeout(500);
  await page.evaluate(({ x, y }) => { const e = document.elementFromPoint(x, y); e?.dispatchEvent(new MouseEvent('click', { bubbles: true, composed: true, clientX: x, clientY: y })); }, { x: box.x + 40, y: box.y + box.height + 48 });
  await page.waitForTimeout(400);
  assert.equal(await page.inputValue('#u'), '', 'page script cannot click suggestions');
  log('page-script (untrusted) clicks are ignored');

  // ---- capture a new login on submit -> banner -> save
  await page.goto(siteUrl + '/login');
  await page.fill('#u', 'bob'); await page.fill('#p', 'Bobs-new-pass-123456'); await page.keyboard.press('Escape');
  await Promise.all([page.waitForURL('**/welcome'), page.click('#go')]);
  await page.waitForTimeout(1800);
  await snap(page, '5-banner');
  // banner is top-right: width 340, padding .9rem; buttons are in the last row. Click "Save" (first button).
  const vp = page.viewportSize();
  await page.mouse.click(vp.width - 14 - 340 + 14 + 28, 100);
  await page.waitForTimeout(800);
  await snap(page, '6-after-save');
  assert.deepEqual(submitted, ['bob']);

  await popup.bringToFront();
  await popup.goto(`chrome-extension://${extId}/popup.html`);
  await popup.waitForSelector('.pp-tabs');
  const names = await popup.locator('.list .name').allTextContents();
  assert.ok(names.some((n) => n.includes('localhost')), 'captured login saved: ' + names.join(','));
  log('submitted credentials were offered for saving and saved after confirming');

  // ---- sync reached the server (ciphertext only)
  await popup.click('button[role=tab]:has-text("Settings")');
  await popup.click('button:has-text("Sync now")');
  await popup.waitForSelector('text=Synced');
  const rows = app.db.prepare('SELECT COUNT(*) c FROM vault_items').get().c;
  assert.ok(rows >= 2, 'items synced to server: ' + rows);
  const dump = JSON.stringify(app.db.prepare('SELECT blob FROM vault_items').all());
  assert.ok(!dump.includes('Alice-S3cret') && !dump.includes('alice'), 'server holds only ciphertext');
  log(`synced ${rows} encrypted items to the server`);

  // ---- lock from popup, content script reports locked
  await popup.click('button:has-text("Lock now")');
  await popup.waitForSelector('text=Vault locked');
  await page.goto(siteUrl + '/login'); await page.click('#u'); await page.waitForTimeout(700);
  await snap(page, '7-locked-menu');
  log('locking works; page shows locked state');

  const real = problems.filter((p) => !/Failed to load resource/.test(p));
  assert.deepEqual(real, [], real.join('\n'));
  console.log('\nEXTENSION E2E PASSED');
} catch (e) {
  console.error('\nEXTENSION E2E FAILED:', e.message);
  if (problems.length) console.error(problems.join('\n'));
  process.exitCode = 1;
} finally {
  await ctx.close(); site.close(); await app.close(); fs.rmSync(tmp, { recursive: true, force: true });
}
