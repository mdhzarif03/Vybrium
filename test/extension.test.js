import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createApp } from '../server/src/app.js';
import { buildExtension, makeZip } from '../scripts/build-extension.js';
import { ApiClient } from '../shared/api.js';
import { registerFlow, loginFlow } from '../shared/flows.js';
import { Vault, MemoryStorage } from '../shared/vault.js';
import { randomId } from '../shared/crypto.js';

const silent = { log() {}, warn() {}, error() {} };
const PW = 'Correct-Horse-Battery-Staple-42';
let app; let base; let outDir; let core; let ext; let makeCore;

function fakeExt() {
  const area = () => { const m = new Map(); return {
    m,
    async get(keys) { const ks = typeof keys === 'string' ? [keys] : Array.isArray(keys) ? keys : Object.keys(keys); const o = {}; for (const k of ks) if (m.has(k)) o[k] = structuredClone(m.get(k)); return o; },
    async set(o) { for (const [k, v] of Object.entries(o)) m.set(k, structuredClone(v)); },
    async remove(keys) { for (const k of [].concat(keys)) m.delete(k); },
  }; };
  const alarms = new Map();
  return { storage: { local: area(), session: area() }, alarms: { create: (n, i) => alarms.set(n, i), clear: (n) => alarms.delete(n), _all: alarms } };
}
const tabSender = (url, tabId = 1, frameId = 0) => ({ tab: { id: tabId }, frameId, url, id: 'self' });

before(async () => {
  app = createApp({ port: 0, host: '127.0.0.1', dbPath: ':memory:', log: silent, minKdfIterations: 1000, defaultKdfIterations: 1000, requireEmailVerification: false, runJobs: false, mailTransport: 'none', rateLimit: { auth: 100000, api: 1000000 } });
  base = `http://127.0.0.1:${(await app.listen()).port}`;
  outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vybrium-ext-'));
  buildExtension({ outDir });
  const mod = await import(pathToFileURL(path.join(outDir, 'chrome', 'core.js')).href);
  makeCore = (e) => mod.createCore({ ext: e, deviceType: 'chrome', deviceName: 'Test extension' });
  ext = fakeExt();
  core = makeCore(ext);
  globalThis.__allowedServerUrl = mod.allowedServerUrl;
});
after(async () => { await app.close(); fs.rmSync(outDir, { recursive: true, force: true }); });

const msg = (type, extra = {}, sender) => core.handle({ type, ...extra }, sender);

test('build output: three browser packages, valid manifests, valid zips, deterministic', async () => {
  const info = JSON.parse(fs.readFileSync(path.join(outDir, 'info.json'), 'utf8'));
  assert.deepEqual(Object.keys(info.files).sort(), ['chrome', 'edge', 'firefox']);
  const cm = JSON.parse(fs.readFileSync(path.join(outDir, 'chrome/manifest.json'), 'utf8'));
  const fm = JSON.parse(fs.readFileSync(path.join(outDir, 'firefox/manifest.json'), 'utf8'));
  assert.equal(cm.manifest_version, 3);
  assert.ok(cm.background.service_worker && !cm.background.scripts);
  assert.ok(fm.background.scripts && fm.browser_specific_settings.gecko.id);
  assert.ok(!cm.permissions.includes('tabs') && !cm.host_permissions, 'no broad host permissions requested');
  for (const t of ['chrome', 'edge', 'firefox']) {
    for (const f of ['popup.js', 'core.js', 'content.js', 'background.js', 'shared/crypto.js', 'icons/icon128.png']) assert.ok(fs.existsSync(path.join(outDir, t, f)), `${t}/${f}`);
  }
  const a = makeZip([{ name: 'b.txt', data: Buffer.from('hello') }, { name: 'a.txt', data: Buffer.from('world'.repeat(50)) }]);
  const b = makeZip([{ name: 'a.txt', data: Buffer.from('world'.repeat(50)) }, { name: 'b.txt', data: Buffer.from('hello') }]);
  assert.ok(a.equals(b), 'zip output does not depend on input order');
  assert.equal(a.readUInt32LE(0), 0x04034b50);
});

test('server address validation: https required except localhost', () => {
  const ok = globalThis.__allowedServerUrl;
  assert.equal(ok('https://vault.example.com/some/path'), 'https://vault.example.com');
  assert.equal(ok('http://localhost:8787'), 'http://localhost:8787');
  assert.throws(() => ok('http://vault.example.com'), /https/);
  assert.throws(() => ok('ftp://x.example.com'), /https/);
  assert.throws(() => ok('not a url'), /valid server/);
});

test('sign in, save, list/match, sync reaches another device, lock/unlock', async () => {
  const email = 'ext-user@example.com';
  await registerFlow(new ApiClient({ baseUrl: base }), { email, password: PW });
  assert.equal((await msg('state')).status, 'out');
  await assert.rejects(msg('login', { serverUrl: 'http://evil.example.com', email, password: PW }), /https/);
  await assert.rejects(msg('login', { serverUrl: base, email, password: 'wrong-password-123' }), /Incorrect|credentials/i);
  const st = await msg('login', { serverUrl: base, email, password: PW });
  assert.equal(st.status, 'in');
  assert.equal(ext.storage.session.m.has('vaultKey'), true);
  assert.ok(!JSON.stringify([...ext.storage.local.m]).includes(PW), 'master password never persisted');

  const { item } = await msg('save', { kind: 'login', data: { name: 'Bank', urls: ['https://bank.example.com/login'], username: 'jane', password: 'Zk9#mQ2$vL7!xR4w' } });
  const list = await msg('list', { url: 'https://accounts.bank.example.com/signin' });
  assert.equal(list.items[0].match, 'domain');
  assert.ok(!('password' in list.items[0]), 'list never returns secrets');
  assert.equal((await msg('list', { url: 'https://other.org' })).items[0].match, null);

  await msg('sync');
  const api = new ApiClient({ baseUrl: base });
  const web = new Vault({ storage: new MemoryStorage(), api });
  const res = await loginFlow(api, { email, password: PW, device: { id: randomId(), name: 'web', type: 'web' } });
  api.getToken = () => res.token;
  await web.unlock(res.vaultKeyBytes);
  await web.sync();
  assert.equal(web.get(item.id).password, 'Zk9#mQ2$vL7!xR4w', 'extension data decrypts on the web app');

  assert.equal((await msg('lock')).status, 'locked');
  assert.equal(ext.storage.session.m.has('vaultKey'), false);
  await assert.rejects(msg('list', {}), (e) => e.code === 'locked');
  await assert.rejects(msg('unlock', { password: 'nope-nope-nope-1' }), /Incorrect master password/);
  assert.equal((await msg('unlock', { password: PW })).status, 'in');
});

test('service worker restart keeps the session unlocked via memory-only session storage', async () => {
  const reborn = makeCore(ext); // same storage, brand-new in-memory state
  const st = await reborn.handle({ type: 'state' });
  assert.equal(st.status, 'in');
  assert.equal((await reborn.handle({ type: 'list', url: null })).items.length, 1);
});

test('content-script safeguards: top frame only, URL-bound credentials, no lookalike domains', async () => {
  const id = (await msg('list', {})).items[0].id;
  const good = tabSender('https://bank.example.com/login');
  const m = await msg('cs:matches', {}, good);
  assert.equal(m.state, 'in');
  assert.equal(m.logins.length, 1);
  assert.ok(!JSON.stringify(m).includes('Zk9#'), 'matches contain no password');
  assert.deepEqual(await msg('cs:credential', { id }, good), { username: 'jane', password: 'Zk9#mQ2$vL7!xR4w' });
  await assert.rejects(msg('cs:matches', {}, tabSender('https://bank.example.com/', 1, 3)), /top-level/, 'iframes are refused');
  await assert.rejects(msg('cs:matches', {}, { tab: { id: 1 }, frameId: 0 }), /top-level/);
  for (const url of ['https://bank.example.com.evil.io/login', 'https://notbank.example.com.evil.io', 'http://bank.example.com/login', 'https://evil.io/?u=bank.example.com']) {
    assert.equal((await msg('cs:matches', {}, tabSender(url))).logins.length, 0, url);
    await assert.rejects(msg('cs:credential', { id }, tabSender(url)), /does not match/, url);
  }
});

test('capture -> pending -> save / update / dismiss / never', async () => {
  const site = tabSender('https://shop.example.org/account/login', 7);
  assert.equal((await msg('cs:capture', { username: 'sam@example.org', password: 'first-password-1' }, site)).ok, true);
  assert.deepEqual(await msg('cs:pending', {}, tabSender('https://shop.example.org/home', 8)), { pending: null }, 'other tabs cannot see it');
  assert.deepEqual(await msg('cs:pending', {}, tabSender('https://evil.example.net/', 7)), { pending: null }, 'other sites cannot see it');
  const p = (await msg('cs:pending', {}, tabSender('https://shop.example.org/home', 7))).pending;
  assert.equal(p.action, 'save'); assert.equal(p.host, 'shop.example.org'); assert.ok(!JSON.stringify(p).includes('first-password'));
  await msg('cs:decide', { decision: 'accept' }, tabSender('https://shop.example.org/home', 7));
  const saved = (await msg('list', { url: 'https://shop.example.org/' })).items.find((i) => i.match);
  assert.equal(saved.username, 'sam@example.org');
  assert.equal((await msg('getLogin', { id: saved.id })).item.password, 'first-password-1');
  assert.equal((await msg('cs:pending', {}, site)).pending, null, 'pending is single use');

  // same password again -> nothing to do; new password -> update prompt
  assert.equal((await msg('cs:capture', { username: 'sam@example.org', password: 'first-password-1' }, site)).ok, false);
  assert.equal((await msg('cs:capture', { username: 'SAM@example.org', password: 'second-password-2' }, site)).ok, true);
  assert.equal((await msg('cs:pending', {}, site)).pending.action, 'update');
  await msg('cs:decide', { decision: 'accept' }, site);
  const upd = await msg('getLogin', { id: saved.id });
  assert.equal(upd.item.password, 'second-password-2');
  assert.equal(upd.item.passwordHistory[0].password, 'first-password-1');
  assert.equal((await msg('list', {})).items.filter((i) => i.username === 'sam@example.org').length, 1, 'no duplicate created');

  // dismiss saves nothing; never blocks future prompts
  await msg('cs:capture', { username: 'x@example.org', password: 'pw-for-dismiss-1' }, site);
  await msg('cs:decide', { decision: 'dismiss' }, site);
  assert.equal((await msg('list', {})).items.some((i) => i.username === 'x@example.org'), false);
  await msg('cs:capture', { username: 'y@example.org', password: 'pw-for-never-123' }, site);
  await msg('cs:decide', { decision: 'never' }, site);
  assert.equal((await msg('cs:capture', { username: 'z@example.org', password: 'another-password-9' }, site)).ok, false);
  assert.ok((await msg('state')).ext.neverSave.includes('example.org'));
  await msg('extSettings', { patch: { neverSave: [], savePrompts: false } });
  assert.equal((await msg('cs:capture', { username: 'z@example.org', password: 'another-password-9' }, site)).ok, false, 'save prompts can be disabled');
  await msg('extSettings', { patch: { savePrompts: true } });
});

test('expired pending captures are discarded', async () => {
  const site = tabSender('https://late.example.org/', 11);
  await msg('cs:capture', { username: 'late@example.org', password: 'late-password-123' }, site);
  const real = Date.now;
  Date.now = () => real() + 120_000;
  try { assert.equal((await msg('cs:pending', {}, site)).pending, null); } finally { Date.now = real; }
});

test('linked authenticator code is only served for matching pages', async () => {
  const { item: totp } = await msg('save', { kind: 'totp', data: { issuer: 'Bank', account: 'jane', secret: 'JBSWY3DPEHPK3PXP', period: 30, digits: 6, algorithm: 'SHA1' } });
  const login = (await msg('list', { url: 'https://bank.example.com/' })).items.find((i) => i.match);
  const full = (await msg('getLogin', { id: login.id })).item;
  await msg('save', { kind: 'login', id: login.id, data: { ...full, totpId: totp.id } });
  const good = tabSender('https://bank.example.com/2fa');
  assert.match((await msg('cs:totp', { id: login.id }, good)).code, /^\d{6}$/);
  await assert.rejects(msg('cs:totp', { id: login.id }, tabSender('https://evil.io/2fa')), /does not match/);
  assert.equal((await msg('cs:matches', {}, good)).logins[0].hasTotp, true);
});

test('auto-lock alarm locks the vault; settings alarm scheduling', async () => {
  await msg('vaultSettings', { patch: { autoLockMinutes: 5 } });
  assert.equal(ext.alarms._all.get('autolock').delayInMinutes, 5);
  assert.ok(ext.alarms._all.has('sync'));
  await core.onAlarm('autolock');
  assert.equal((await msg('state')).status, 'locked');
  assert.equal((await msg('cs:matches', {}, tabSender('https://bank.example.com/'))).state, 'locked');
  assert.equal((await msg('cs:capture', { username: 'a', password: 'b' }, tabSender('https://bank.example.com/'))).ok, false);
  await msg('unlock', { password: PW });
});

test('sign out removes the local encrypted copy and session', async () => {
  await msg('logout');
  assert.equal((await msg('state')).status, 'out');
  const keys = [...ext.storage.local.m.keys()];
  assert.ok(!keys.some((k) => k.startsWith('vb.records.')) && !keys.includes('session'));
  assert.equal(ext.storage.session.m.size, 0);
});
