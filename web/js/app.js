import { ApiClient } from '/shared/api.js';
import { Vault } from '/shared/vault.js';
import { loginFlow, unlockFlow } from '/shared/flows.js';
import { h, clear, icon, logoMark, toast, confirmDialog } from './ui.js';
import { IdbStorage } from './idb.js';
import { loadSession, saveSession, clearSession, deviceId, deviceName, applyTheme, cachedTheme } from './session.js';
import { setLanguage, t } from './i18n.js';
import * as auth from './views/auth.js';

const root = document.getElementById('app');
applyTheme(cachedTheme());

const NAV = [
  ['dashboard', 'home', 'Dashboard'], ['vault', 'key', 'Password vault'], ['authenticator', 'clock', 'Authenticator'], ['generator', 'wand', 'Generator'],
  ['security', 'shield', 'Security intelligence'], ['identity', 'map', 'Digital identity map'], ['devices', 'device', 'Devices & sessions'],
  ['activity', 'bell', 'Activity & alerts'], ['sync', 'sync', 'Sync & backup'], ['settings', 'gear', 'Settings'], ['extension', 'puzzle', 'Browser extension'],
];
const VIEWS = {
  dashboard: () => import('./views/dashboard.js'), vault: () => import('./views/vault.js'), authenticator: () => import('./views/authenticator.js'),
  generator: () => import('./views/generator.js'), security: () => import('./views/security.js'), identity: () => import('./views/identity.js'),
  devices: () => import('./views/devices.js'), activity: () => import('./views/activity.js'), sync: () => import('./views/sync.js'),
  settings: () => import('./views/settings.js'), extension: () => import('./views/extension.js'),
};

export const app = {
  api: null, cfg: {}, vault: null, session: null, keyBytes: null, status: 'boot',
  toast, h,
  nav(path) { location.hash = '#' + path; },
  listeners: new Set(),
  on(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); },
  emit(ev) { for (const fn of this.listeners) { try { fn(ev); } catch { /* ignore */ } } },

  // ----- session lifecycle -----
  async _openVault(keyBytes) {
    this.keyBytes = keyBytes;
    this.vault = new Vault({ storage: new IdbStorage('vybrium-' + this.session.user.id), api: this.api });
    await this.vault.unlock(keyBytes);
    this.vault.on((ev) => { if (ev === 'change' || ev === 'synced' || ev === 'load') this._applySettings(); this.emit('vault:' + ev); });
    this._applySettings();
    this.status = 'in';
    this._startAutoLock();
    this.startSync();
  },
  _applySettings() {
    const st = this.vault.settings();
    applyTheme(st.theme);
    setLanguage(st.language);
    this._autoLockMs = (st.autoLockMinutes || 0) * 60_000;
  },
  async login(email, password) {
    const res = await loginFlow(this.api, { email, password, device: { id: deviceId(), name: deviceName(), type: 'web' } });
    this.session = { token: res.token, email: res.user.email, user: res.user, kdfIterations: res.kdfIterations, protectedVaultKey: res.protectedVaultKey, deviceId: res.deviceId, expiresAt: res.expiresAt };
    saveSession(this.session);
    await this._openVault(res.vaultKeyBytes);
  },
  async unlock(password) {
    const s = this.session;
    const { vaultKeyBytes } = await unlockFlow({ email: s.email, password, kdfIterations: s.kdfIterations, protectedVaultKey: s.protectedVaultKey });
    await this._openVault(vaultKeyBytes);
  },
  lock() {
    this.stopSync();
    clearTimeout(this._lockTimer);
    this.keyBytes?.fill(0);
    this.keyBytes = null;
    this.vault?.lock();
    this.vault = null;
    this.status = 'locked';
    route();
  },
  async logout({ remote = true, message } = {}) {
    this.stopSync();
    clearTimeout(this._lockTimer);
    if (remote && this.session) { try { await this.api.logout(); } catch { /* offline or already invalid */ } }
    const uid = this.session?.user?.id;
    try { if (uid) await new IdbStorage('vybrium-' + uid).clearAll(); } catch { /* ignore */ }
    this.keyBytes?.fill(0);
    this.keyBytes = null;
    this.vault = null;
    this.session = null;
    clearSession();
    this.status = 'out';
    if (message) toast(message, 'info', 6000);
    location.hash = '#/login';
    route();
  },
  updateSession(patch) { Object.assign(this.session, patch); saveSession(this.session); },

  // ----- sync -----
  startSync() {
    this.stopSync();
    const doSync = () => this.vault?.settings().autoSync !== false && this.vault?.sync().catch(() => {});
    this.vault.sync().catch(() => {});
    this._syncTimer = setInterval(doSync, 60_000);
    this._onOnline = () => this.vault?.sync().catch(() => {});
    window.addEventListener('online', this._onOnline);
    this._sse = new AbortController();
    const loop = async (delay = 2000) => {
      while (!this._sse.signal.aborted) {
        try { await this.api.events((ev) => { if (ev === 'sync') doSync(); else if (ev === 'hello') delay = 2000; }, this._sse.signal); } catch (e) { if (e.name === 'AbortError') return; }
        await new Promise((r) => setTimeout(r, delay));
        delay = Math.min(delay * 2, 60_000);
      }
    };
    loop();
  },
  stopSync() {
    clearInterval(this._syncTimer);
    this._sse?.abort();
    if (this._onOnline) window.removeEventListener('online', this._onOnline);
  },
  _startAutoLock() {
    const reset = () => {
      clearTimeout(this._lockTimer);
      if (this.status === 'in' && this._autoLockMs > 0) this._lockTimer = setTimeout(() => this.lock(), this._autoLockMs);
    };
    if (!this._lockBound) {
      for (const ev of ['mousemove', 'keydown', 'click', 'touchstart', 'scroll']) window.addEventListener(ev, () => reset(), { passive: true });
      this._lockBound = true;
    }
    this._resetLock = reset;
    reset();
  },
};

app.api = new ApiClient({
  baseUrl: '',
  getToken: () => app.session?.token || null,
  onUnauthorized: () => { if (app.status !== 'out') app.logout({ remote: false, message: 'You were signed out (session expired or revoked from another device).' }); },
});

// ----- routing -----
function parseHash() {
  const raw = location.hash.replace(/^#/, '') || '/';
  const [path, qs] = raw.split('?');
  return { path, params: Object.fromEntries(new URLSearchParams(qs || '')) };
}
let current = null;
async function route() {
  current?.cleanup?.();
  current = null;
  document.body.classList.remove('nav-open');
  const { path, params } = parseHash();
  clear(root);

  // public pages that work regardless of session state
  if (['/verify', '/reset', '/approve-device', '/forgot', '/register'].includes(path) && app.status !== 'in') {
    const v = auth[path.slice(1).replace(/-./g, (m) => m[1].toUpperCase())](app, params);
    return mount(v);
  }
  if (app.status === 'locked') return mount(auth.unlock(app));
  if (app.status !== 'in') {
    if (path !== '/login' && path !== '/') location.hash = '#/login';
    return mount(auth.login(app));
  }
  const name = path.split('/')[1] || 'dashboard';
  if (!VIEWS[name]) { location.hash = '#/dashboard'; return; }
  const shell = buildShell(name);
  mount({ el: shell.el });
  const mod = await VIEWS[name]();
  if (parseHash().path.split('/')[1] !== name && !(name === 'dashboard' && !parseHash().path.split('/')[1])) return;
  const view = await mod.default(app, { params, sub: path.split('/')[2] });
  clear(shell.content);
  shell.content.append(view.el || view);
  current = { cleanup: () => { shell.cleanup(); view.cleanup?.(); } };
}
function mount(v) {
  root.append(v.el || v);
  current = { cleanup: v.cleanup };
}

function buildShell(active) {
  const unsub = [];
  const syncDot = h('span', { class: 'dot' });
  const syncText = h('span', {}, '');
  const badge = h('span', { class: 'badge', hidden: true });
  const updateSync = () => {
    const st = app.vault.status;
    syncDot.className = 'dot ' + (st.syncing ? 'busy' : st.error ? 'err' : 'ok');
    const pending = app.vault.pendingCount();
    syncText.textContent = st.syncing ? 'Syncing...' : st.error ? (st.offline ? `Offline${pending ? ` - ${pending} change${pending > 1 ? 's' : ''} waiting` : ''}` : 'Sync error') : `Synced ${st.lastSyncAt ? new Date(st.lastSyncAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : ''}`;
  };
  updateSync();
  unsub.push(app.on((ev) => { if (ev.startsWith('vault:')) updateSync(); }));
  app.api.account().then((a) => { if (a.stats.unreadAlerts) { badge.textContent = a.stats.unreadAlerts; badge.hidden = false; } }).catch(() => {});

  const content = h('main', { class: 'main', id: 'main', tabindex: '-1' });
  const GROUPS = [['Workspace', ['dashboard', 'vault', 'authenticator', 'generator']], ['Protection', ['security', 'identity']], ['Account', ['devices', 'activity', 'sync', 'settings', 'extension']]];
  const navItem = ([id, ic, label]) => h('a', { href: '#/' + id, 'aria-current': id === active ? 'page' : null }, icon(ic), t('nav.' + id, label), id === 'activity' ? badge : null);
  const nav = h('nav', { class: 'nav', 'aria-label': 'Main' }, GROUPS.map(([title, ids]) => [h('div', { class: 'nav-group' }, title), ids.map((id) => navItem(NAV.find((n) => n[0] === id)))]));
  const sidebar = h('aside', { class: 'sidebar' },
    h('div', { class: 'brand' }, logoMark(26), 'Vybrium'),
    nav,
    h('div', { class: 'side-foot' },
      h('div', { class: 'syncbar' }, syncDot, syncText),
      h('div', { class: 'who' }, h('div', { class: 'avatar', 'aria-hidden': 'true' }, (app.session.email || '?').charAt(0).toUpperCase()), h('span', { title: app.session.email }, app.session.email)),
      h('div', { class: 'actions' },
        h('button', { onclick: () => app.lock() }, icon('lock', 15), t('action.lock', 'Lock')),
        h('button', { onclick: async () => { if (await confirmDialog('Sign out', 'Sign out of this device? Your encrypted local copy will be removed from this browser.', { confirmLabel: 'Sign out' })) app.logout(); } }, icon('logout', 15), t('action.logout', 'Sign out')))));
  const topbar = h('div', { class: 'topbar' }, h('button', { class: 'icon-btn', 'aria-label': 'Menu', onclick: () => document.body.classList.toggle('nav-open') }, icon('menu')), logoMark(24), h('strong', {}, 'Vybrium'));
  const el = h('div', { class: 'shell' }, sidebar, h('div', {}, topbar, content));
  return { el, content, cleanup: () => unsub.forEach((u) => u()) };
}

app.route = route;
window.addEventListener('hashchange', () => { if (app.status !== 'boot') route(); });

// ----- boot -----
(async () => {
  try { app.cfg = await app.api.config(); } catch { app.cfg = {}; }
  const saved = loadSession();
  if (saved?.token) { app.session = saved; app.status = 'locked'; } else app.status = 'out';
  if (!location.hash || location.hash === '#/') location.hash = app.status === 'locked' ? '#/dashboard' : '#/login';
  route();
})();

// The service worker caches the app shell (network-first) so the web app still opens offline.
// Vault data itself lives in IndexedDB as ciphertext; the service worker never touches /api/ responses.
if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});
