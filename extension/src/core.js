// Vybrium extension core: all vault logic lives here, behind a message API. `ext` is an injected subset of the
// WebExtension API (storage.local, storage.session, alarms) so the same code runs in Chrome, Edge, Firefox and in tests.
//
// Security model
//  - The vault key exists only in memory (storage.session, which is memory-only and not exposed to content scripts)
//    and is removed on lock, auto-lock and browser exit.
//  - Content scripts get NO secrets by default. They may ask for matches (names/usernames only) for the URL of the
//    top-level frame, and may request a credential only for an item whose saved URL matches that same URL.
//  - Credentials captured on form submit stay inside the background (storage.session) until the user decides.
import { ApiClient } from './shared/api.js';
import { Vault } from './shared/vault.js';
import { loginFlow, unlockFlow } from './shared/flows.js';
import { toB64, fromB64 } from './shared/crypto.js';
import { findMatches, parseUrl, registrableDomain, displayDomain } from './shared/urlmatch.js';
import { generatePassword, generatePassphrase } from './shared/generator.js';
import { generateTOTP } from './shared/totp.js';

export const EXT_VERSION = '0.1.1';
const PENDING_TTL = 90_000;
const noop = () => {};

class ExtStorage {
  constructor(local, userId) { this.local = local; this.rk = `vb.records.${userId}`; this.mk = `vb.meta.${userId}`; this.recs = null; this.meta = null; }
  async _load() {
    if (this.recs) return;
    const got = await this.local.get([this.rk, this.mk]);
    this.recs = got[this.rk] || {};
    this.meta = got[this.mk] || {};
  }
  async getMeta(k) { await this._load(); return this.meta[k]; }
  async setMeta(k, v) { await this._load(); this.meta[k] = v; await this.local.set({ [this.mk]: this.meta }); }
  async allRecords() { await this._load(); return Object.values(this.recs).map((r) => structuredClone(r)); }
  async putRecord(r) { await this._load(); this.recs[r.id] = structuredClone(r); await this.local.set({ [this.rk]: this.recs }); }
  async deleteRecord(id) { await this._load(); delete this.recs[id]; await this.local.set({ [this.rk]: this.recs }); }
  async clearAll() { this.recs = {}; this.meta = {}; await this.local.remove([this.rk, this.mk]); }
}

export function allowedServerUrl(input) {
  let u;
  try { u = new URL(String(input).trim()); } catch { throw new Error('Enter a valid server address, for example https://vault.example.com'); }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) throw new Error('The server address must use https:// (plain http is only allowed for localhost).');
  return u.origin;
}

export function createCore({ ext, fetchImpl, deviceType = 'chrome', deviceName = 'Browser extension', newId = () => crypto.randomUUID() }) {
  const local = ext.storage.local;
  const sess = ext.storage.session;
  let session = null; // persisted login session (no secrets beyond the bearer token and the wrapped vault key)
  let vault = null;
  let api = null;
  let extSettings = { savePrompts: true, neverSave: [] };
  let loaded = false;

  const makeApi = () => new ApiClient({
    baseUrl: session?.serverUrl || '',
    getToken: () => session?.token || null,
    fetchImpl,
    onUnauthorized: () => { forceSignOut().catch(noop); },
  });

  async function ensure() {
    if (!loaded) {
      const got = await local.get(['session', 'extSettings']);
      session = got.session || null;
      extSettings = { savePrompts: true, neverSave: [], ...(got.extSettings || {}) };
      loaded = true;
    }
    if (session && !api) api = makeApi();
    if (session && !vault) {
      const { vaultKey } = await sess.get('vaultKey');
      if (vaultKey) await openVault(fromB64(vaultKey), false);
    }
  }
  async function openVault(keyBytes, persistKey = true) {
    vault = new Vault({ storage: new ExtStorage(local, session.user.id), api });
    await vault.unlock(keyBytes);
    if (persistKey) await sess.set({ vaultKey: toB64(keyBytes) });
    startAlarms();
  }
  function startAlarms() {
    ext.alarms.create('sync', { periodInMinutes: 1 });
    touch();
  }
  function touch() {
    if (!vault?.unlocked) return;
    const minutes = vault.settings().autoLockMinutes;
    if (minutes > 0) ext.alarms.create('autolock', { delayInMinutes: Math.max(1, minutes) });
    else ext.alarms.clear('autolock');
  }
  async function lock() {
    await sess.remove(['vaultKey', 'pending']);
    vault?.lock();
    vault = null;
    ext.alarms.clear('autolock');
    ext.alarms.clear('sync');
  }
  async function forceSignOut() {
    await lock();
    if (session) { try { await new ExtStorage(local, session.user.id).clearAll(); } catch { /* ignore */ } }
    session = null; api = null;
    await local.remove('session');
  }
  const persistSession = () => local.set({ session });
  async function getDeviceId() {
    let { deviceId } = await local.get('deviceId');
    if (!deviceId) { deviceId = newId(); await local.set({ deviceId }); }
    return deviceId;
  }
  const stateOf = () => ({
    status: !session ? 'out' : vault?.unlocked ? 'in' : 'locked',
    email: session?.email || null, serverUrl: session?.serverUrl || null, displayName: session?.user?.displayName || '',
    sync: vault ? { ...vault.status, pending: vault.pendingCount(), conflicts: vault.conflicts().length } : null,
    settings: vault?.unlocked ? vault.settings() : null, ext: extSettings, version: EXT_VERSION,
  });
  const strip = (l) => ({ id: l.id, name: l.name, username: l.username || l.email || '', urls: l.urls || [], favorite: !!l.favorite, category: l.category || '', hasTotp: !!l.totpId, updatedAt: l.updatedAt });
  const need = () => { if (!vault?.unlocked) { const e = new Error('Vault is locked'); e.code = 'locked'; throw e; } };
  const bg = (p) => p.catch(noop);

  // ----- top-frame url of a content-script message (never trust a url supplied by the page) -----
  function topFrame(sender) {
    if (!sender?.tab || sender.frameId !== 0 || !sender.url) { const e = new Error('Only the top-level page may use this'); e.code = 'frame'; throw e; }
    if (!parseUrl(sender.url)) { const e = new Error('Unsupported page'); e.code = 'url'; throw e; }
    return sender.url;
  }
  const matchedLogin = (id, url) => {
    const m = findMatches(vault.logins(), url).find((x) => x.login.id === id);
    if (!m) { const e = new Error('This login does not match the current page'); e.code = 'nomatch'; throw e; }
    return m.login;
  };
  const sameSite = (a, b) => { const x = parseUrl(a); const y = parseUrl(b); return !!x && !!y && registrableDomain(x.hostname) === registrableDomain(y.hostname); };

  const H = {
    // ---------- state & session ----------
    async state() { return stateOf(); },
    async login({ serverUrl, email, password }) {
      const origin = allowedServerUrl(serverUrl);
      if (session) await forceSignOut();
      api = new ApiClient({ baseUrl: origin, getToken: () => session?.token || null, fetchImpl, onUnauthorized: () => { forceSignOut().catch(noop); } });
      const res = await loginFlow(api, { email: email.trim(), password, device: { id: await getDeviceId(), name: deviceName, type: deviceType } });
      session = { serverUrl: origin, token: res.token, email: res.user.email, user: res.user, kdfIterations: res.kdfIterations, protectedVaultKey: res.protectedVaultKey, deviceId: res.deviceId, expiresAt: res.expiresAt };
      await persistSession();
      await openVault(res.vaultKeyBytes);
      bg(vault.sync());
      return stateOf();
    },
    async unlock({ password }) {
      if (!session) throw new Error('Not signed in');
      const { vaultKeyBytes } = await unlockFlow({ email: session.email, password, kdfIterations: session.kdfIterations, protectedVaultKey: session.protectedVaultKey });
      await openVault(vaultKeyBytes);
      bg(vault.sync());
      return stateOf();
    },
    async lock() { await lock(); return stateOf(); },
    async logout() { if (api && session) { try { await api.logout(); } catch { /* offline */ } } await forceSignOut(); return stateOf(); },
    async sync() { need(); try { await vault.sync(); } catch (e) { return { ...stateOf(), error: e.message, offline: !!e.offline }; } return stateOf(); },
    async extSettings({ patch }) {
      extSettings = { ...extSettings, ...patch };
      await local.set({ extSettings });
      return stateOf();
    },
    async vaultSettings({ patch }) { need(); await vault.saveSettings(patch); touch(); bg(vault.sync()); return stateOf(); },

    // ---------- vault access for the (trusted) popup ----------
    async list({ url }) {
      need(); touch();
      const logins = vault.logins();
      const matchIds = new Map(url ? findMatches(logins, url).map((m) => [m.login.id, m.match]) : []);
      return { items: logins.map((l) => ({ ...strip(l), match: matchIds.get(l.id) || null })).sort((a, b) => (b.match === 'exact') - (a.match === 'exact') || (!!b.match) - (!!a.match) || (b.favorite - a.favorite) || a.name.localeCompare(b.name)) };
    },
    async getLogin({ id }) { need(); touch(); const l = vault.get(id); if (!l || l.kind !== 'login') throw new Error('Not found'); return { item: l, totp: l.totpId ? vault.get(l.totpId) || null : null }; },
    async totps() { need(); touch(); return { items: vault.totps() }; },
    async save({ kind, data, id }) {
      need(); touch();
      if (!['login', 'totp'].includes(kind)) throw new Error('Not supported from the extension');
      const saved = await vault.save(kind, data, id || null);
      bg(vault.sync());
      return { item: saved };
    },
    async remove({ id }) { need(); touch(); await vault.remove(id); bg(vault.sync()); return { ok: true }; },
    async generate() { need(); const g = vault.settings().generator; return { password: g.mode === 'passphrase' ? generatePassphrase({ words: g.words, separator: g.separator ?? '-', capitalize: !!g.capitalize, includeNumber: !!g.includeNumber }) : generatePassword(g) }; },

    // ---------- content script API (top frame only) ----------
    async 'cs:matches'(_m, sender) {
      const url = topFrame(sender);
      await ensure();
      if (!session) return { state: 'out' };
      if (!vault?.unlocked) return { state: 'locked' };
      touch();
      const ms = findMatches(vault.logins(), url);
      return {
        state: 'in',
        logins: ms.map((m) => ({ id: m.login.id, name: m.login.name, username: m.login.username || m.login.email || '', match: m.match, hasTotp: !!(m.login.totpId && vault.get(m.login.totpId)) })),
        savePrompts: extSettings.savePrompts,
      };
    },
    async 'cs:credential'({ id }, sender) {
      const url = topFrame(sender); need(); touch();
      const l = matchedLogin(id, url);
      return { username: l.username || l.email || '', password: l.password || '' };
    },
    async 'cs:totp'({ id }, sender) {
      const url = topFrame(sender); need(); touch();
      const l = matchedLogin(id, url);
      const t = l.totpId && vault.get(l.totpId);
      if (!t) throw new Error('No authenticator linked to this login');
      return { code: await generateTOTP(t) };
    },
    async 'cs:generate'(_m, sender) { topFrame(sender); need(); touch(); return H.generate(); },
    async 'cs:capture'({ username, password }, sender) {
      const url = topFrame(sender);
      if (!vault?.unlocked || !extSettings.savePrompts) return { ok: false };
      const u = parseUrl(url);
      if (!password || typeof password !== 'string' || password.length > 1024 || (username && String(username).length > 512)) return { ok: false };
      if (extSettings.neverSave.includes(registrableDomain(u.hostname))) return { ok: false };
      const user = String(username || '').trim();
      const existing = findMatches(vault.logins(), url).map((m) => m.login).find((l) => (l.username || l.email || '').toLowerCase() === user.toLowerCase());
      if (existing && existing.password === password) return { ok: false };
      const pending = { action: existing ? 'update' : 'save', id: existing?.id || null, url, username: user, password, tabId: sender.tab.id, ts: Date.now() };
      await sess.set({ pending });
      return { ok: true };
    },
    async 'cs:pending'(_m, sender) {
      const url = topFrame(sender);
      const { pending } = await sess.get('pending');
      if (!pending || pending.tabId !== sender.tab.id || Date.now() - pending.ts > PENDING_TTL || !sameSite(pending.url, url) || !vault?.unlocked) return { pending: null };
      return { pending: { action: pending.action, username: pending.username, host: displayDomain(pending.url), existingName: pending.id ? vault.get(pending.id)?.name : null } };
    },
    async 'cs:decide'({ decision }, sender) {
      topFrame(sender);
      const { pending } = await sess.get('pending');
      await sess.remove('pending');
      if (!pending || pending.tabId !== sender.tab.id || Date.now() - pending.ts > PENDING_TTL) return { ok: false };
      need();
      const u = parseUrl(pending.url);
      if (decision === 'never') { extSettings.neverSave = [...new Set([...extSettings.neverSave, registrableDomain(u.hostname)])]; await local.set({ extSettings }); return { ok: true }; }
      if (decision !== 'accept') return { ok: true };
      if (pending.action === 'update') {
        const cur = vault.get(pending.id);
        if (cur) await vault.save('login', { ...cur, password: pending.password }, cur.id);
      } else {
        const isEmail = /@/.test(pending.username);
        await vault.save('login', { name: displayDomain(pending.url), urls: [`${u.origin}/`], username: pending.username, email: isEmail ? pending.username : '', password: pending.password, notes: '', category: 'General', tags: [], favorite: false, folderId: '', extra: [] });
      }
      bg(vault.sync());
      return { ok: true };
    },
  };

  return {
    state: stateOf,
    async handle(msg, sender) {
      await ensure();
      const fn = H[msg?.type];
      if (!fn) throw new Error('Unknown message');
      return fn(msg, sender);
    },
    async onAlarm(name) {
      await ensure();
      if (name === 'autolock') await lock();
      else if (name === 'sync' && vault?.unlocked && vault.settings().autoSync !== false) bg(vault.sync());
    },
    async init() { await ensure(); },
    _debug: () => ({ vault, session }),
  };
}
