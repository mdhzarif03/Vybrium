// End-to-end browser test of the web app (needs Playwright + Chromium: `npm i -D playwright` or a preinstalled one).
// Run: node --no-warnings test/e2e-web.mjs   (optionally SHOTS=/some/dir to save screenshots)
import { createRequire } from 'node:module';
import fs from 'node:fs';
import assert from 'node:assert/strict';
import { createApp } from '../server/src/app.js';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const shots = process.env.SHOTS;
if (shots) fs.mkdirSync(shots, { recursive: true });

const silent = { log() {}, warn() {}, error() {} };
const app = createApp({ port: 0, host: '127.0.0.1', dbPath: ':memory:', log: silent, minKdfIterations: 1000, defaultKdfIterations: 1000, requireEmailVerification: false, runJobs: false, mailTransport: 'none', rateLimit: { auth: 100000, api: 1000000 } });
const addr = await app.listen();
const base = `http://127.0.0.1:${addr.port}`;
const browser = await chromium.launch();
const context = await browser.newContext({ viewport: { width: 1280, height: 860 }, deviceScaleFactor: 1, colorScheme: process.env.SCHEME || 'light' });
const page = await context.newPage();
const problems = [];
let offline = false; // network failures are expected while the test goes offline on purpose
page.on('pageerror', (e) => problems.push('pageerror: ' + e.message));
page.on('console', (m) => { if (m.type() === 'error' && !offline) problems.push('console: ' + m.text()); });
page.on('requestfailed', (r) => { if (!offline && !/pwnedpasswords|vault\/events/.test(r.url())) problems.push('requestfailed: ' + r.url() + ' ' + r.failure()?.errorText); });
const snap = async (name) => { if (shots) await page.screenshot({ path: `${shots}/${name}.png` }); };
const PW = 'Correct-Horse-Battery-Staple-42';
const EMAIL = 'e2e@example.com';
let step = 0;
const log = (m) => console.log(`${String(++step).padStart(2, '0')}. ${m}`);

try {
  await page.goto(base);
  await page.waitForSelector('text=Sign in to Vybrium');
  await snap('01-login');
  log('login screen renders');

  await page.click('text=Create account');
  await page.fill('input[type=email]', EMAIL);
  const pws = page.locator('input[type=password]');
  await pws.nth(0).fill(PW);
  await pws.nth(1).fill(PW);
  await page.check('input[type=checkbox]');
  await snap('02-register');
  await page.click('button:has-text("Create account")');
  await page.waitForSelector('text=Save your recovery key');
  const recovery = await page.textContent('.recovery');
  assert.match(recovery, /^([0-9A-Z]{4}-){12}[0-9A-Z]{4}$/);
  await snap('03-recovery');
  await page.check('.modal input[type=checkbox]');
  await page.click('.modal button:has-text("Continue")');
  await page.waitForSelector('h1:has-text("Welcome")');
  log('registered, recovery key shown, signed in to dashboard');

  // ---- vault: add a login with a generated password
  await page.goto(base + '/#/vault');
  await page.click('button:has-text("New login")');
  await page.fill('.modal input >> nth=0', 'Example Bank');
  await page.fill('input[placeholder="https://example.com/login"]', 'https://bank.example.com/login');
  await page.fill('.modal input[autocomplete=off] >> nth=0', 'jane');
  await page.fill('.modal input[type=email]', 'jane@gmail.example');
  await page.click('.modal button:has-text("Generate")');
  await page.click('.modal button:has-text("Use this password")');
  const generated = await page.inputValue('.modal input.mono');
  assert.ok(generated.length === 20, 'generated 20 chars');
  await page.click('.modal button:has-text("Save")');
  await page.waitForSelector('.list .name:has-text("Example Bank")');
  await page.click('.list li:has-text("Example Bank")');
  await page.waitForSelector('dd:has-text("bank.example.com")');
  await snap('04-vault');
  log('login created, appears in list and detail pane');

  // second login that reuses the same password, weak one -> analysis
  for (const [name, url, pwd] of [['Shop', 'https://shop.example.org', generated], ['Forum', 'https://forum.example.net', 'password1']]) {
    await page.click('button:has-text("New login")');
    await page.fill('.modal input >> nth=0', name);
    await page.fill('input[placeholder="https://example.com/login"]', url);
    await page.fill('.modal input.mono', pwd);
    await page.click('.modal button:has-text("Save")');
    await page.waitForSelector(`.list .name:has-text("${name}")`);
  }
  log('more logins added');

  // ---- authenticator
  await page.goto(base + '/#/authenticator');
  await page.click('button:has-text("Add account") >> nth=0');
  await page.fill('.modal input[placeholder="e.g. GitHub"]', 'GitHub');
  await page.fill('.modal input[placeholder="Base32 secret key"]', 'JBSWY3DPEHPK3PXP');
  await page.click('.modal button:has-text("Save")');
  await page.waitForSelector('.totp-code');
  await page.waitForFunction(() => /^\d{3} \d{3}$/.test(document.querySelector('.totp-code')?.textContent || ''));
  await snap('05-authenticator');
  log('authenticator code generated: ' + (await page.textContent('.totp-code')));

  // ---- every page renders without errors
  for (const r of ['dashboard', 'generator', 'security', 'identity', 'devices', 'activity', 'sync', 'settings', 'extension']) {
    await page.goto(base + '/#/' + r);
    await page.waitForSelector('main h1', { timeout: 8000 });
    await page.waitForTimeout(300);
    await snap('page-' + r);
  }
  await page.goto(base + '/#/security');
  await page.waitForSelector('text=Reused passwords');
  assert.ok((await page.textContent('main')).includes('Weak passwords'));
  log('all pages rendered; security analysis shows reused + weak');

  // ---- sync status
  await page.goto(base + '/#/sync');
  await page.waitForSelector('text=Up to date');
  await page.click('button:has-text("Back up now")');
  await page.waitForSelector('td:has-text("manual")');
  log('sync up to date, manual backup created');

  // ---- lock / unlock
  await page.click('.side-foot button:has-text("Lock")');
  await page.waitForSelector('text=Vault locked');
  await page.fill('input[type=password]', 'wrong-password-wrong');
  await page.click('button:has-text("Unlock")');
  await page.waitForSelector('text=Incorrect master password');
  await page.fill('input[type=password]', PW);
  await page.click('button:has-text("Unlock")');
  await page.waitForSelector('main h1');
  log('lock/unlock works (wrong password rejected)');

  // ---- reload => locked, data still there after unlock (IndexedDB)
  await page.reload();
  await page.waitForSelector('text=Vault locked');
  await page.fill('input[type=password]', PW);
  await page.click('button:has-text("Unlock")');
  await page.goto(base + '/#/vault');
  await page.waitForSelector('.list .name:has-text("Example Bank")');
  log('reload requires master password; vault restored from local encrypted cache');

  // ---- offline: service worker serves the shell, data readable
  await page.waitForTimeout(800);
  offline = true;
  await context.setOffline(true);
  await page.reload();
  await page.waitForSelector('text=Vault locked', { timeout: 10000 });
  await page.fill('input[type=password]', PW);
  await page.click('button:has-text("Unlock")');
  await page.goto(base + '/#/vault').catch(() => {});
  await page.waitForSelector('.list .name:has-text("Shop")', { timeout: 10000 });
  await snap('06-offline');
  log('offline: app shell loads and synchronized data is readable');
  await context.setOffline(false);
  await page.waitForTimeout(500);
  offline = false;

  // ---- identity map
  await page.goto(base + '/#/identity');
  await page.waitForSelector('svg g.node');
  assert.ok((await page.locator('svg g.node').count()) >= 3);
  await snap('07-identity');
  log('identity map rendered with nodes');

  // ---- mobile layout
  await page.setViewportSize({ width: 390, height: 800 });
  await page.goto(base + '/#/dashboard');
  await page.waitForSelector('main h1');
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  assert.ok(overflow <= 1, 'no horizontal scroll on mobile (' + overflow + 'px)');
  await snap('08-mobile');
  log('mobile layout has no horizontal overflow');

  const real = problems.filter((p) => !/Failed to load resource.*(40[14]|50[01])/.test(p));
  assert.deepEqual(real, [], 'no browser errors:\n' + real.join('\n'));
  log('no console errors');
  console.log('\nE2E PASSED');
} catch (e) {
  await snap('failure').catch(() => {});
  console.error('\nE2E FAILED:', e.message);
  if (problems.length) console.error('Browser problems:\n' + problems.join('\n'));
  process.exitCode = 1;
} finally {
  await browser.close();
  await app.close();
}
