import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../server/src/app.js';
import { ApiClient } from '../shared/api.js';
import { registerFlow, loginFlow, changePasswordFlow, recoverWithKeyFlow, resetAndWipeFlow, rotateRecoveryFlow, buildEncryptedExport, importEncryptedExport } from '../shared/flows.js';
import { Vault, MemoryStorage } from '../shared/vault.js';
import { randomId } from '../shared/crypto.js';

const silent = { log() {}, warn() {}, error() {} };
let app;
let base;
const PW = 'Correct-Horse-Battery-Staple-42';
let seq = 0;
const uniqueEmail = () => `user${++seq}-${Date.now()}@example.com`;

before(async () => {
  app = createApp({
    port: 0, host: '127.0.0.1', dbPath: ':memory:', publicUrl: 'http://localhost:8787', log: silent,
    minKdfIterations: 1000, defaultKdfIterations: 1000, requireEmailVerification: true, runJobs: false,
    rateLimit: { auth: 100000, api: 1000000 }, lockoutThreshold: 3, lockoutMinutes: 15, mailTransport: 'none',
    hibpApiKey: '', autoBackupIntervalMs: 0, backupsKeep: 3,
  });
  const addr = await app.listen();
  base = `http://127.0.0.1:${addr.port}`;
});
after(() => app.close());

const lastMail = (to, re) => [...app.svc.mailer.sent].reverse().find((m) => m.to === to && re.test(m.subject));
const tokenFrom = (mail) => /token=([A-Za-z0-9_-]+)/.exec(mail.text)[1];

/** A "device": its own API client, storage and vault. */
function device(email, name = 'Test device') {
  const state = { token: null };
  const api = new ApiClient({ baseUrl: base, getToken: () => state.token });
  const vault = new Vault({ storage: new MemoryStorage(), api });
  const id = randomId();
  return {
    api, vault, id, state, email,
    async login(password = PW) {
      const res = await loginFlow(api, { email, password, device: { id, name, type: 'web' } });
      state.token = res.token;
      await vault.unlock(res.vaultKeyBytes);
      Object.assign(state, { res });
      return res;
    },
  };
}
async function signUp(verify = true) {
  const email = uniqueEmail();
  const api = new ApiClient({ baseUrl: base });
  const reg = await registerFlow(api, { email, password: PW, displayName: 'Tester' });
  if (verify) await api.verifyEmail(tokenFrom(lastMail(email, /Verify/)));
  return { email, reg };
}

test('registration, email verification gate, login, wrong password', async () => {
  const { email, reg } = await signUp(false);
  assert.equal(reg.verificationRequired, true);
  assert.match(reg.recoveryKey, /^([0-9A-Z]{4}-){12}[0-9A-Z]{4}$/);
  const d = device(email);
  await assert.rejects(d.login(), (e) => e.code === 'email_unverified');
  await d.api.verifyEmail(tokenFrom(lastMail(email, /Verify/)));
  await assert.rejects(d.api.verifyEmail(tokenFrom(lastMail(email, /Verify/))), (e) => e.code === 'invalid_token', 'token is single use');
  const res = await d.login();
  assert.equal(res.user.email, email);
  assert.ok(res.token.length > 30);
  assert.equal((await d.api.account()).user.emailVerified, true);
  await assert.rejects(device(email).login('wrong password!'), (e) => e.status === 401 && e.code === 'invalid_credentials');
  await assert.rejects(device('nobody@example.com').login(), (e) => e.status === 401 && e.code === 'invalid_credentials', 'same error for unknown accounts');
  await assert.rejects(new ApiClient({ baseUrl: base }).register({ email, authHash: 'x' }), (e) => e.status === 400 || e.status === 409);
  const again = await registerFlow(new ApiClient({ baseUrl: base }), { email, password: PW }).catch((e) => e);
  assert.equal(again.code, 'email_taken');
});

test('lockout after repeated failures, and recovery after success path is blocked while locked', async () => {
  const { email } = await signUp();
  for (let i = 0; i < 3; i++) await assert.rejects(device(email).login('nope-nope-nope'), (e) => e.status === 401);
  await assert.rejects(device(email).login(PW), (e) => e.status === 429 && e.code === 'account_locked');
  app.db.prepare('UPDATE users SET locked_until=0 WHERE email=?').run(email);
  await device(email).login(PW);
});

test('zero knowledge: server database never contains the master password, vault key or plaintext items', async () => {
  const { email } = await signUp();
  const d = device(email);
  await d.login();
  await d.vault.save('login', { name: 'Very Secret Bank', urls: ['https://bank.example'], username: 'jane.doe', password: 'Zebra!Quartz#7788pw', notes: 'pin is 4821' });
  await d.vault.save('totp', { issuer: 'Bank', account: 'jane', secret: 'JBSWY3DPEHPK3PXP' });
  await d.vault.sync();
  const dump = [];
  for (const t of ['users', 'vault_items', 'sessions', 'devices', 'activity', 'alerts', 'tokens', 'backups']) {
    dump.push(JSON.stringify(app.db.prepare(`SELECT * FROM ${t}`).all()));
  }
  const all = dump.join('\n');
  for (const secret of [PW, 'Very Secret Bank', 'jane.doe', 'Zebra!Quartz#7788pw', 'pin is 4821', 'JBSWY3DPEHPK3PXP', 'bank.example']) {
    assert.ok(!all.includes(secret), `database must not contain: ${secret}`);
  }
  const row = app.db.prepare('SELECT auth_hash FROM users WHERE email=?').get(email);
  assert.match(row.auth_hash, /^s1\$/, 'auth value is stored scrypt-hashed');
});

test('sync across two devices: push, pull, edit, delete, conflicts (keep-both)', async () => {
  const { email } = await signUp();
  const a = device(email, 'Laptop');
  const b = device(email, 'Phone');
  await a.login();
  await b.login();
  const item = await a.vault.save('login', { name: 'Shared', urls: ['https://s.example'], username: 'u', password: 'pw-one-long-enough!' });
  await a.vault.save('folder', { name: 'Work' });
  const s1 = await a.vault.sync();
  assert.equal(s1.pushed, 2);
  const s2 = await b.vault.sync();
  assert.equal(s2.pulled, 2);
  assert.equal(b.vault.get(item.id).name, 'Shared');
  assert.equal(b.vault.folders()[0].name, 'Work');

  // concurrent edits
  await a.vault.save('login', { ...a.vault.get(item.id), name: 'Edited on laptop' }, item.id);
  await b.vault.save('login', { ...b.vault.get(item.id), name: 'Edited on phone' }, item.id);
  await a.vault.sync();
  const st = await b.vault.sync();
  assert.equal(st.conflicts, 1);
  const names = b.vault.logins().map((l) => l.name).sort();
  assert.deepEqual(names, ['Edited on laptop', 'Edited on phone (conflict copy)'], 'server version wins, local edit preserved as a copy');
  assert.equal(b.vault.conflicts().length, 0);
  await b.vault.sync();
  await a.vault.sync();
  assert.equal(a.vault.logins().length, 2, 'conflict copy propagates');

  // delete propagates
  await a.vault.remove(item.id);
  await a.vault.sync();
  await b.vault.sync();
  assert.equal(b.vault.get(item.id), undefined);

  // manual policy keeps a conflict pending until resolved
  const c = await a.vault.save('login', { name: 'Manual', urls: ['https://m.example'], password: 'x'.repeat(16) });
  await a.vault.sync(); await b.vault.sync();
  await a.vault.saveSettings({ conflictPolicy: 'manual' });
  await b.vault.saveSettings({ conflictPolicy: 'manual' });
  await a.vault.sync(); await b.vault.sync();
  await a.vault.save('login', { ...a.vault.get(c.id), name: 'A wins' }, c.id);
  await b.vault.save('login', { ...b.vault.get(c.id), name: 'B wins' }, c.id);
  await a.vault.sync();
  await b.vault.sync();
  assert.equal(b.vault.conflicts().length, 1);
  assert.equal(b.vault.pendingCount() >= 1, true);
  await b.vault.resolveConflict(c.id, 'local');
  await b.vault.sync();
  await a.vault.sync();
  assert.equal(a.vault.get(c.id).name, 'B wins');
  assert.equal(b.vault.conflicts().length, 0);
});

test('offline: changes queue locally and sync after reconnect', async () => {
  const { email } = await signUp();
  const a = device(email);
  await a.login();
  const goodFetch = a.api.fetch;
  a.api.fetch = async () => { throw new TypeError('offline'); };
  await a.vault.save('login', { name: 'Offline item', urls: ['https://o.example'], password: 'pw-offline-123456' });
  await assert.rejects(a.vault.sync(), (e) => e.offline === true);
  assert.equal(a.vault.status.offline, true);
  assert.equal(a.vault.pendingCount(), 1);
  assert.equal(a.vault.logins().length, 1, 'data still readable offline');
  a.api.fetch = goodFetch;
  await a.vault.sync();
  assert.equal(a.vault.pendingCount(), 0);
  const fresh = device(email, 'Other');
  await fresh.login();
  await fresh.vault.sync();
  assert.equal(fresh.vault.logins()[0].name, 'Offline item');
});

test('sessions and devices: list, remote logout, remove device, trust, logout-all', async () => {
  const { email } = await signUp();
  const a = device(email, 'Laptop');
  const b = device(email, 'Phone');
  await a.login();
  await b.login();
  const { sessions } = await a.api.sessions();
  assert.equal(sessions.length, 2);
  assert.equal(sessions.filter((s) => s.current).length, 1);
  const { devices } = await a.api.devices();
  assert.deepEqual(devices.map((d) => d.name).sort(), ['Laptop', 'Phone']);
  await a.api.updateDevice(b.id, { trusted: true });
  assert.equal((await a.api.devices()).devices.find((d) => d.id === b.id).trusted, true);
  // remote logout of the phone's session
  await a.api.revokeSession(sessions.find((s) => !s.current).id);
  await assert.rejects(b.api.account(), (e) => e.status === 401);
  await b.login();
  await a.api.removeDevice(b.id);
  await assert.rejects(b.api.account(), (e) => e.status === 401);
  const act = await a.api.activity();
  const types = act.events.map((e) => e.type);
  for (const t of ['login', 'device_removed', 'session_revoked', 'device_trusted']) assert.ok(types.includes(t), `activity has ${t}`);
  // new-device notification
  assert.ok(lastMail(email, /New device/), 'login notification email sent');
  await a.api.logoutAll();
  await assert.rejects(a.api.account(), (e) => e.status === 401);
});

test('change master password: keeps vault, signs out other sessions, old password stops working', async () => {
  const { email } = await signUp();
  const a = device(email, 'A');
  const b = device(email, 'B');
  await a.login();
  await b.login();
  await a.vault.save('login', { name: 'Keep me', urls: ['https://k.example'], password: 'pw-keep-1234567890' });
  await a.vault.sync();
  const NEW = 'A-Brand-New-Master-Password-77';
  await assert.rejects(changePasswordFlow(a.api, { email, currentPassword: 'wrong', newPassword: NEW, vaultKeyBytes: a.state.res.vaultKeyBytes, kdfIterations: 1000 }), (e) => e.status === 401);
  await changePasswordFlow(a.api, { email, currentPassword: PW, newPassword: NEW, vaultKeyBytes: a.state.res.vaultKeyBytes, kdfIterations: 1000 });
  await a.api.account(); // current session survives
  await assert.rejects(b.api.account(), (e) => e.status === 401, 'other sessions revoked');
  await assert.rejects(device(email).login(PW), (e) => e.status === 401);
  const c = device(email, 'C');
  await c.login(NEW);
  await c.vault.sync();
  assert.equal(c.vault.logins()[0].name, 'Keep me');
  assert.ok(lastMail(email, /master password was changed/));
});

test('forgot password: recovery key preserves the vault; wrong key is rejected', async () => {
  const { email, reg } = await signUp();
  const a = device(email);
  await a.login();
  await a.vault.save('login', { name: 'Precious', urls: ['https://p.example'], password: 'pw-precious-12345678' });
  await a.vault.sync();
  await a.api.logout();
  const anon = new ApiClient({ baseUrl: base });
  await anon.forgotPassword(email);
  await anon.forgotPassword('ghost@example.com'); // identical response, no error
  const token = tokenFrom(lastMail(email, /Reset/));
  const wrongKey = (await registerFlow(new ApiClient({ baseUrl: base }), { email: uniqueEmail(), password: PW })).recoveryKey;
  await assert.rejects(recoverWithKeyFlow(anon, { token, email, recoveryKey: wrongKey, newPassword: 'x'.repeat(14) }), /does not match/);
  const NEW = 'Recovered-Password-Is-Long-9';
  await recoverWithKeyFlow(anon, { token, email, recoveryKey: reg.recoveryKey, newPassword: NEW });
  await assert.rejects(recoverWithKeyFlow(anon, { token, email, recoveryKey: reg.recoveryKey, newPassword: NEW }), (e) => e.code === 'invalid_token', 'reset token is single use');
  const b = device(email, 'After reset');
  await b.login(NEW);
  await b.vault.sync();
  assert.equal(b.vault.logins()[0].name, 'Precious');
});

test('forgot password without recovery key: vault is erased, devices reset to the new epoch', async () => {
  const { email } = await signUp();
  const a = device(email);
  await a.login();
  const keep = await a.vault.save('login', { name: 'Old data', urls: ['https://old.example'], password: 'pw-old-123456789012' });
  await a.vault.sync();
  const anon = new ApiClient({ baseUrl: base });
  await anon.forgotPassword(email);
  const NEW = 'Wiped-And-Restarted-Password-1';
  const { recoveryKey } = await resetAndWipeFlow(anon, { token: tokenFrom(lastMail(email, /Reset/)), email, newPassword: NEW });
  assert.match(recoveryKey, /^[0-9A-Z-]{64}$/);
  await assert.rejects(a.api.account(), (e) => e.status === 401);
  assert.equal(app.db.prepare("SELECT COUNT(*) c FROM vault_items WHERE user_id=(SELECT id FROM users WHERE email=?)").get(email).c, 0);
  // the old device still has a local cache from the previous epoch; after re-login a sync resets it
  const res = await loginFlow(a.api, { email, password: NEW, device: { id: a.id, name: 'x', type: 'web' } });
  a.state.token = res.token;
  const unsynced = await a.vault.save('login', { name: 'Written after wipe', urls: ['https://new.example'], password: 'pw-new-1234567890123' });
  await a.vault.unlock(res.vaultKeyBytes); // reload from storage with the NEW vault key: old records cannot be decrypted
  assert.ok(a.vault.undecryptable.size >= 1);
  await a.vault.sync();
  assert.equal(a.vault.get(keep.id), undefined);
  assert.ok(unsynced.id);
});

test('recovery key rotation', async () => {
  const { email, reg } = await signUp();
  const a = device(email);
  const res = await a.login();
  const newKey = await rotateRecoveryFlow(a.api, { email, password: PW, kdfIterations: 1000, vaultKeyBytes: res.vaultKeyBytes });
  assert.notEqual(newKey, reg.recoveryKey);
  const anon = new ApiClient({ baseUrl: base });
  await anon.forgotPassword(email);
  const token = tokenFrom(lastMail(email, /Reset/));
  await assert.rejects(recoverWithKeyFlow(anon, { token, email, recoveryKey: reg.recoveryKey, newPassword: 'y'.repeat(14) }), /does not match/, 'old recovery key no longer works');
  await recoverWithKeyFlow(anon, { token, email, recoveryKey: newKey, newPassword: 'Another-Long-Password-5' });
});

test('server-side backups: automatic, manual, restore, retention', async () => {
  const { email } = await signUp();
  const a = device(email);
  await a.login();
  const x = await a.vault.save('login', { name: 'Version 1', urls: ['https://b.example'], password: 'pw-backup-1234567' });
  await a.vault.sync(); // autoBackupIntervalMs = 0 => automatic snapshot taken
  let list = (await a.api.backups()).backups;
  assert.ok(list.some((b) => b.kind === 'auto'));
  const manual = (await a.api.createBackup()).backups.find((b) => b.kind === 'manual');
  assert.equal(manual.itemCount, 1);
  await a.vault.save('login', { ...a.vault.get(x.id), name: 'Version 2' }, x.id);
  const extra = await a.vault.save('login', { name: 'Added later', urls: ['https://later.example'], password: 'pw-later-123456789' });
  await a.vault.sync();
  const r = await a.api.restoreBackup(manual.id);
  assert.equal(r.restored, 1);
  assert.equal(r.removed, 1);
  await a.vault.sync();
  assert.equal(a.vault.get(x.id).name, 'Version 1');
  assert.equal(a.vault.get(extra.id), undefined);
  const dl = await a.api.downloadBackup(manual.id);
  assert.equal(dl.snapshot.items.length, 1);
  assert.ok(!JSON.stringify(dl).includes('Version 1'));
  for (let i = 0; i < 5; i++) await a.api.createBackup();
  list = (await a.api.backups()).backups;
  assert.ok(list.filter((b) => b.kind === 'manual').length <= 3, 'retention limit applied');
  await a.api.deleteBackup(list[0].id);
});

test('encrypted export / import round trip between accounts', async () => {
  const { email } = await signUp();
  const a = device(email);
  const res = await a.login();
  await a.vault.save('login', { name: 'Portable', urls: ['https://port.example'], username: 'me', password: 'pw-portable-1234567' });
  const file = buildEncryptedExport(a.vault, { email, kdfIterations: res.kdfIterations, protectedVaultKey: res.protectedVaultKey });
  assert.ok(!JSON.stringify(file).includes('Portable'));
  const { email: e2 } = await signUp();
  const b = device(e2);
  await b.login();
  await assert.rejects(importEncryptedExport(b.vault, file, 'wrong'), /Incorrect master password/);
  assert.equal(await importEncryptedExport(b.vault, file, PW), 1);
  assert.equal(b.vault.logins()[0].name, 'Portable');
});

test('live updates over server-sent events', async () => {
  const { email } = await signUp();
  const a = device(email, 'A');
  const b = device(email, 'B');
  await a.login();
  await b.login();
  const ctrl = new AbortController();
  const events = [];
  const stream = b.api.events((ev, data) => events.push([ev, data]), ctrl.signal).catch(() => {});
  await new Promise((r) => setTimeout(r, 150));
  await a.vault.save('login', { name: 'Live', urls: ['https://live.example'], password: 'pw-live-1234567890' });
  await a.vault.sync();
  for (let i = 0; i < 40 && !events.some(([e]) => e === 'sync'); i++) await new Promise((r) => setTimeout(r, 50));
  ctrl.abort();
  await stream;
  assert.ok(events.some(([e]) => e === 'hello'));
  assert.ok(events.some(([e]) => e === 'sync'), 'device B was notified of the change made on device A');
});

test('device approval flow (email link and from a trusted session)', async () => {
  const { email } = await signUp();
  const a = device(email, 'First');
  await a.login();
  await a.api.updateAccount({ prefs: { requireDeviceApproval: true } });
  const b = device(email, 'Second');
  await assert.rejects(b.login(), (e) => e.status === 403 && e.code === 'device_approval_required');
  assert.ok(lastMail(email, /Approve a new/));
  await assert.rejects(b.api.account(), (e) => e.status === 401);
  await a.api.approveDevice(b.id);
  await b.login();
  const c = device(email, 'Third');
  await assert.rejects(c.login(), (e) => e.code === 'device_approval_required');
  await new ApiClient({ baseUrl: base }).approveDeviceByToken(tokenFrom(lastMail(email, /Approve a new/)));
  await c.login();
});

test('account preferences validation, alerts, breach service reporting', async () => {
  const { email } = await signUp();
  const a = device(email);
  await a.login();
  const r = await a.api.updateAccount({ displayName: 'New Name', prefs: { theme: 'dark', sessionLifetimeDays: 14 } });
  assert.equal(r.user.displayName, 'New Name');
  assert.equal(r.user.prefs.theme, 'dark');
  await assert.rejects(a.api.updateAccount({ prefs: { theme: 'neon' } }), (e) => e.status === 400);
  await assert.rejects(a.api.updateAccount({ prefs: { isAdmin: true } }), (e) => e.status === 400);
  assert.equal((await a.api.securityStatus()).breachMonitoringAvailable, false);
  await assert.rejects(a.api.breachCheck([email]), (e) => e.status === 501 && e.code === 'breach_service_not_configured');
  await a.api.markAllAlertsRead();
  assert.equal((await a.api.account()).stats.unreadAlerts, 0);
});

test('breach monitoring with a (mocked) HIBP key creates deduplicated alerts', async () => {
  const mock = createApp({
    port: 0, host: '127.0.0.1', dbPath: ':memory:', log: silent, minKdfIterations: 1000, defaultKdfIterations: 1000, runJobs: false, requireEmailVerification: false,
    hibpApiKey: 'test-key', mailTransport: 'none', rateLimit: { auth: 100000, api: 1000000 },
    fetchImpl: async (url) => (String(url).includes('breached%40example.com') ? new Response(JSON.stringify([{ Name: 'Adobe' }, { Name: 'LinkedIn' }]), { status: 200 }) : new Response('', { status: 404 })),
  });
  const addr = await mock.listen();
  try {
    const api = new ApiClient({ baseUrl: `http://127.0.0.1:${addr.port}` });
    await registerFlow(api, { email: 'breached@example.com', password: PW });
    const res = await loginFlow(api, { email: 'breached@example.com', password: PW, device: { id: randomId(), name: 'd', type: 'web' } });
    const authed = new ApiClient({ baseUrl: `http://127.0.0.1:${addr.port}`, getToken: () => res.token });
    const out = await authed.breachCheck(['breached@example.com', 'clean@example.com']);
    assert.deepEqual(out.results.map((r) => r.breaches.length), [2, 0]);
    await authed.breachCheck(['breached@example.com']);
    const alerts = (await authed.alerts()).alerts.filter((a) => a.type === 'breach');
    assert.equal(alerts.length, 1, 'same breach set is not alerted twice');
  } finally { await mock.close(); }
});

test('account deletion removes everything', async () => {
  const { email } = await signUp();
  const a = device(email);
  const res = await a.login();
  await a.vault.save('login', { name: 'Gone', urls: ['https://g.example'], password: 'pw-gone-1234567890' });
  await a.vault.sync();
  await assert.rejects(a.api.deleteAccount('A'.repeat(44)), (e) => e.status === 401);
  await a.api.deleteAccount(res.authHash);
  for (const t of ['users', 'vault_items', 'sessions', 'devices', 'activity', 'alerts', 'backups']) {
    const c = app.db.prepare(`SELECT COUNT(*) c FROM ${t} WHERE ${t === 'users' ? 'email' : 'user_id'} = ${t === 'users' ? '?' : '(SELECT id FROM users WHERE email=?)'}`).get(email).c;
    assert.equal(c, 0, t);
  }
  await assert.rejects(device(email).login(), (e) => e.status === 401);
});

test('HTTP hardening: headers, CORS, payload limits, auth required, static traversal', async () => {
  const res = await fetch(base + '/api/config');
  assert.match(res.headers.get('content-security-policy'), /default-src 'self'/);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.equal(res.headers.get('cache-control'), 'no-store');
  const pre = await fetch(base + '/api/auth/login', { method: 'OPTIONS', headers: { Origin: 'chrome-extension://abcdef' } });
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get('access-control-allow-origin'), 'chrome-extension://abcdef');
  const evil = await fetch(base + '/api/config', { headers: { Origin: 'https://evil.example' } });
  assert.equal(evil.headers.get('access-control-allow-origin'), null);
  assert.equal((await fetch(base + '/api/account')).status, 401);
  assert.equal((await fetch(base + '/api/account', { headers: { Authorization: 'Bearer ' + 'a'.repeat(43) } })).status, 401);
  assert.equal((await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: 'x' })).status, 415);
  assert.equal((await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{bad' })).status, 400);
  assert.equal((await fetch(base + '/api/nope')).status, 404);
  assert.equal((await fetch(base + '/api/health', { method: 'POST' })).status, 405);
  for (const p of ['/../package.json', '/%2e%2e/package.json', '/shared/../package.json', '/..%2fpackage.json', '/shared/%2e%2e/%2e%2e/etc/passwd']) {
    const r = await fetch(base + p);
    assert.notEqual(r.status, 200, p);
    assert.ok(!(await r.text()).includes('"name": "vybrium"'), p);
  }
  assert.equal((await fetch(base + '/shared/crypto.js')).status, 200);
});

test('vault sync input validation', async () => {
  const { email } = await signUp();
  const a = device(email);
  await a.login();
  const bad = (body) => a.api.vaultSync(body);
  await assert.rejects(bad({ cursor: 0, changes: [{ id: '../x', kind: 'login', blob: 'v1.AAAA.BBBB', baseRevision: 0 }] }), (e) => e.status === 400);
  await assert.rejects(bad({ cursor: 0, changes: [{ id: 'ok', kind: 'evil', blob: 'v1.AAAAAAAAAAAAAAAAAAAA.BBBB', baseRevision: 0 }] }), (e) => e.status === 400);
  await assert.rejects(bad({ cursor: 0, changes: [{ id: 'ok', kind: 'login', blob: 'plaintext password here!!', baseRevision: 0 }] }), (e) => e.status === 400);
  await assert.rejects(bad({ cursor: -1 }), (e) => e.status === 400);
  await assert.rejects(bad({ cursor: 0, epoch: 999 }), (e) => e.code === 'epoch_mismatch');
  const ok = await bad({ cursor: 0, changes: [] });
  assert.equal(ok.hasMore, false);
});
