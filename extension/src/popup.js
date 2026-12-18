import { h, fill, icon, logoMark, toast, field, copyText, confirmDialog, pill, strengthBar, emptyState, debounce } from './ui.js';
import { generateTOTP, secondsRemaining, parseOtpauth, base32Decode } from './shared/totp.js';
import { generatePassword, generatePassphrase } from './shared/generator.js';
import { estimateStrength } from './shared/strength.js';
import { parseUrl, displayDomain } from './shared/urlmatch.js';

const ext = globalThis.chrome ?? globalThis.browser; // callback style works in all three browsers
const root = document.getElementById('app');

const call = (msg) => new Promise((resolve, reject) => {
  ext.runtime.sendMessage(msg, (r) => {
    const err = ext.runtime.lastError;
    if (err) return reject(new Error(err.message));
    if (!r) return reject(new Error('No response from the extension'));
    return r.ok ? resolve(r.data) : reject(Object.assign(new Error(r.error), { code: r.code, offline: r.offline }));
  });
});
const activeTab = () => new Promise((resolve) => { try { ext.tabs.query({ active: true, currentWindow: true }, (t) => resolve(t?.[0] || null)); } catch { resolve(null); } });
const tabUrl = (t) => (t?.url && parseUrl(t.url) ? t.url : null);

let S = null; // background state
let tab = null; let tabHref = null;
let view = 'logins';
let timers = [];
const clearTimers = () => { timers.forEach(clearInterval); timers = []; };

async function refresh() {
  clearTimers();
  try { S = await call({ type: 'state' }); } catch (e) { S = null; fill(root, h('div', { class: 'pp-body' }, h('div', { class: 'notice danger' }, e.message))); return; }
  if (S.status === 'out') return renderLogin();
  if (S.status === 'locked') return renderUnlock();
  return renderMain();
}

// ---------------- sign in / unlock ----------------
function shell(body, tabs) {
  return h('div', { class: 'pp' }, h('div', { class: 'pp-head' }, logoMark(22), h('strong', { class: 'grow' }, 'Vybrium'), tabs === undefined ? null : h('span', { class: 'muted small' }, S?.email || '')), h('div', { class: 'pp-body' }, body), tabs);
}
function renderLogin() {
  const server = h('input', { type: 'url', placeholder: 'https://vault.example.com', value: S.serverUrl || '', required: true });
  const email = h('input', { type: 'email', autocomplete: 'username', required: true });
  const pw = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const err = h('div', { class: 'notice danger', hidden: true, role: 'alert' });
  const btn = h('button', { class: 'primary', type: 'submit', style: { width: '100%', justifyContent: 'center' } }, 'Sign in');
  const form = h('form', { onsubmit: async (e) => {
    e.preventDefault(); err.hidden = true; btn.disabled = true; btn.textContent = 'Signing in...';
    try { await call({ type: 'login', serverUrl: server.value, email: email.value, password: pw.value }); pw.value = ''; await refresh(); } catch (ex) { err.textContent = ex.code === 'invalid_credentials' ? 'Incorrect email or master password.' : ex.message; err.hidden = false; } finally { btn.disabled = false; btn.textContent = 'Sign in'; }
  } }, err, field('Server address', server, 'Where your Vybrium server runs. Shown in the web app under "Browser extension".'), field('Email', email), field('Master password', pw), btn);
  fill(root, shell(h('div', {}, h('h2', {}, 'Sign in'), h('p', { class: 'muted small' }, 'Your master password stays on this device.'), form)));
  (S.serverUrl ? email : server).focus();
}
function renderUnlock() {
  const pw = h('input', { type: 'password', autocomplete: 'current-password', required: true, autofocus: true });
  const err = h('div', { class: 'notice danger', hidden: true, role: 'alert' });
  const form = h('form', { onsubmit: async (e) => { e.preventDefault(); err.hidden = true; try { await call({ type: 'unlock', password: pw.value }); await refresh(); } catch (ex) { err.textContent = ex.message; err.hidden = false; pw.value = ''; } } },
    err, field('Master password', pw), h('button', { class: 'primary', type: 'submit', style: { width: '100%', justifyContent: 'center' } }, icon('unlock'), 'Unlock'));
  fill(root, shell(h('div', {}, h('h2', {}, 'Vault locked'), h('p', { class: 'muted small' }, S.email), form,
    h('p', { style: { marginTop: '1rem' } }, h('a', { href: '#', onclick: async (e) => { e.preventDefault(); if (await confirmDialog('Sign out', 'Sign out and remove the local encrypted copy from this browser?', { confirmLabel: 'Sign out' })) { await call({ type: 'logout' }); refresh(); } } }, 'Sign out of this browser')))));
  pw.focus();
}

// ---------------- main ----------------
async function renderMain() {
  tab = await activeTab(); tabHref = tabUrl(tab);
  const tabsEl = h('div', { class: 'pp-tabs', role: 'tablist' }, [['logins', 'key', 'Logins'], ['codes', 'clock', 'Codes'], ['generate', 'wand', 'Generate'], ['settings', 'gear', 'Settings']].map(([id, ic, label]) =>
    h('button', { role: 'tab', 'aria-selected': String(view === id), onclick: () => { view = id; renderMain(); } }, icon(ic, 18), label)));
  const body = h('div');
  fill(root, shell(body, tabsEl));
  clearTimers();
  try { await ({ logins: viewLogins, codes: viewCodes, generate: viewGenerate, settings: viewSettings }[view])(body); } catch (e) {
    if (e.code === 'locked') return refresh();
    fill(body, h('div', { class: 'notice danger' }, e.message));
  }
}

// ----- logins -----
async function viewLogins(body, detailId = null, q = '') {
  if (detailId) return viewLoginDetail(body, detailId);
  const { items } = await call({ type: 'list', url: tabHref });
  const search = h('input', { type: 'search', placeholder: 'Search logins', value: q, 'aria-label': 'Search logins', oninput: debounce(() => draw(), 80) });
  const listEl = h('div');
  const row = (it) => h('li', { onclick: () => viewLogins(body, it.id), tabindex: 0 }, h('div', { class: 'avatar' }, (it.name || '?').charAt(0).toUpperCase()), h('div', { class: 'grow' }, h('div', { class: 'name' }, it.favorite && '★ ', it.name), h('div', { class: 'sub' }, it.username || displayDomain(it.urls[0]))),
    it.match && h('button', { class: 'primary', onclick: async (e) => { e.stopPropagation(); const { item } = await call({ type: 'getLogin', id: it.id }); fillPage(item); } }, 'Fill'));
  function draw() {
    const term = search.value.trim().toLowerCase();
    const shown = items.filter((i) => !term || `${i.name} ${i.username} ${i.urls.join(' ')}`.toLowerCase().includes(term));
    const here = shown.filter((i) => i.match); const rest = shown.filter((i) => !i.match);
    fill(listEl, here.length > 0 && [h('h3', { class: 'sec' }, `This site${tabHref ? ' - ' + displayDomain(tabHref) : ''}`), h('ul', { class: 'list' }, here.map(row))],
      rest.length > 0 && [h('h3', { class: 'sec' }, here.length ? 'All logins' : 'Logins'), h('ul', { class: 'list' }, rest.map(row))],
      !shown.length && emptyState(items.length ? 'No matches' : 'No logins yet', items.length ? '' : 'Save one with the button above, or sign in to a website and Vybrium will offer to save it.'));
  }
  fill(body, h('div', { class: 'row', style: { flexWrap: 'nowrap' } }, h('div', { class: 'grow' }, search), h('button', { class: 'primary', onclick: () => editLogin(body) }, icon('plus'), 'New')), listEl);
  draw();
}
async function fillPage(item) {
  if (!tab) return toast('No active page', 'error');
  ext.tabs.sendMessage(tab.id, { type: 'fill', username: item.username || item.email || '', password: item.password || '' }, { frameId: 0 }, (r) => {
    void ext.runtime.lastError;
    if (r?.ok) window.close(); else toast('No login form found on this page', 'error');
  });
}
async function viewLoginDetail(body, id) {
  const { item, totp } = await call({ type: 'getLogin', id });
  const copy = (t, label, clear = 30) => copyText(t, { label: `${label} copied`, clearAfterSec: clear });
  const secret = (label, value) => { const sp = h('span', { class: 'secret' }, '••••••••••'); let on = false; return [h('dt', {}, label), h('dd', {}, sp, h('button', { class: 'icon-btn', 'aria-label': 'Show', onclick: () => { on = !on; sp.textContent = on ? value : '••••••••••'; } }, icon('eye', 16)), h('button', { class: 'icon-btn', 'aria-label': `Copy ${label}`, onclick: () => copy(value, label, label === 'Password' ? 30 : 0) }, icon('copy', 16)))]; };
  const code = h('span', { class: 'totp-code' }, '------'); const left = h('span', { class: 'muted small' });
  const url = item.urls?.[0]; const safe = url && parseUrl(url)?.href;
  fill(body, h('div', { class: 'row between' }, h('button', { class: 'ghost', onclick: () => viewLogins(body) }, '← Back'), h('div', { class: 'row' },
    safe && h('button', { onclick: () => ext.tabs.create({ url: safe }) }, icon('external', 16)), h('button', { onclick: () => editLogin(body, item) }, icon('edit', 16), 'Edit'),
    h('button', { class: 'danger', 'aria-label': 'Delete', onclick: async () => { if (await confirmDialog('Delete login', `Delete "${item.name}" from all devices?`, { danger: true, confirmLabel: 'Delete' })) { await call({ type: 'remove', id: item.id }); viewLogins(body); } } }, icon('trash', 16)))),
  h('h2', { style: { marginTop: '.6rem' } }, item.name),
  h('dl', { class: 'kv' }, url && [h('dt', {}, 'Website'), h('dd', {}, displayDomain(url))], item.username && [h('dt', {}, 'Username'), h('dd', {}, item.username, h('button', { class: 'icon-btn', 'aria-label': 'Copy username', onclick: () => copy(item.username, 'Username', 0) }, icon('copy', 16)))],
    item.email && [h('dt', {}, 'Email'), h('dd', {}, item.email)], item.password && secret('Password', item.password), item.password && [h('dt', {}, 'Strength'), h('dd', {}, strengthBar(estimateStrength(item.password, [item.name, item.username])))],
    totp && [h('dt', {}, '2FA code'), h('dd', {}, code, left, h('button', { class: 'icon-btn', 'aria-label': 'Copy code', onclick: async () => copy(await generateTOTP(totp), 'Code') }, icon('copy', 16)))],
    item.notes && [h('dt', {}, 'Notes'), h('dd', { style: { whiteSpace: 'pre-wrap' } }, item.notes)]),
  h('p', { class: 'muted small' }, 'Folders, tags and recovery details are edited in the web app.'));
  if (totp) { const t = async () => { code.textContent = (await generateTOTP(totp)).replace(/^(\d{3})(\d+)$/, '$1 $2'); left.textContent = `${secondsRemaining(totp)}s`; }; t(); timers.push(setInterval(t, 1000)); }
}
function editLogin(body, existing = null) {
  const e = { name: '', urls: [tabHref ? parseUrl(tabHref).origin + '/' : ''], username: '', password: '', notes: '', ...existing };
  const name = h('input', { value: e.name || (existing ? '' : tabHref ? displayDomain(tabHref) : ''), autofocus: true });
  const url = h('input', { value: e.urls?.[0] || '', placeholder: 'https://example.com', inputmode: 'url' });
  const user = h('input', { value: e.username || e.email || '', autocomplete: 'off' });
  const pw = h('input', { type: 'password', value: e.password || '', class: 'mono', autocomplete: 'new-password' });
  const meter = h('div'); const upd = () => fill(meter, pw.value ? strengthBar(estimateStrength(pw.value, [name.value, user.value])) : ''); pw.addEventListener('input', upd); upd();
  const notes = h('textarea', {}, e.notes || '');
  const err = h('div', { class: 'notice danger', hidden: true });
  fill(body, h('h2', {}, existing ? 'Edit login' : 'New login'), err, field('Name', name), field('Website', url), field('Username or email', user),
    h('div', { class: 'field' }, h('span', { class: 'label' }, 'Password'), h('div', { class: 'row', style: { flexWrap: 'nowrap' } }, h('div', { class: 'grow' }, pw),
      h('button', { class: 'icon-btn', 'aria-label': 'Show password', onclick: () => { pw.type = pw.type === 'password' ? 'text' : 'password'; } }, icon('eye')),
      h('button', { onclick: async () => { pw.value = (await call({ type: 'generate' })).password; pw.type = 'text'; upd(); } }, icon('wand', 16), 'Generate')), meter),
    field('Notes', notes),
    h('div', { class: 'row end' }, h('button', { onclick: () => (existing ? viewLogins(body, existing.id) : viewLogins(body)) }, 'Cancel'), h('button', { class: 'primary', onclick: async () => {
      try {
        const u = url.value.trim(); const p = u ? parseUrl(u) : null;
        if (u && !p) throw new Error('Enter a valid http(s) website address');
        if (!name.value.trim() && !p) throw new Error('Enter a name or website');
        const isMail = /@/.test(user.value);
        const { item } = await call({ type: 'save', kind: 'login', id: existing?.id, data: { ...existing, name: name.value.trim() || displayDomain(p.href), urls: p ? [p.href] : [], username: user.value.trim(), email: isMail ? user.value.trim() : existing?.email || '', password: pw.value, notes: notes.value } });
        viewLogins(body, item.id);
      } catch (ex) { err.textContent = ex.message; err.hidden = false; }
    } }, 'Save')));
}

// ----- authenticator -----
let jsqrDecode = (data, w, h2) => globalThis.jsQR?.(data, w, h2, { inversionAttempts: 'attemptBoth' })?.data || null;
async function scanPageForQr() {
  const dataUrl = await new Promise((resolve, reject) => ext.tabs.captureVisibleTab(null, { format: 'png' }, (u) => (ext.runtime.lastError ? reject(new Error(ext.runtime.lastError.message)) : resolve(u))));
  const img = new Image(); img.src = dataUrl; await img.decode();
  const c = document.createElement('canvas'); c.width = img.width; c.height = img.height;
  const ctx = c.getContext('2d', { willReadFrequently: true }); ctx.drawImage(img, 0, 0);
  const d = ctx.getImageData(0, 0, c.width, c.height);
  const text = jsqrDecode(d.data, d.width, d.height);
  if (!text) throw new Error('No QR code found on the visible part of the page. Scroll so the QR code is fully visible and try again.');
  return text;
}
async function viewCodes(body) {
  const { items } = await call({ type: 'totps' });
  const rows = new Map();
  const tick = async () => { for (const [id, n] of rows) { const it = items.find((x) => x.id === id); n.t.textContent = `${secondsRemaining(it)}s`; const c = await generateTOTP(it); n.code.textContent = c.length === 6 ? `${c.slice(0, 3)} ${c.slice(3)}` : c; n.code.dataset.raw = c; } };
  fill(body, h('div', { class: 'row between' }, h('h2', { style: { margin: 0 } }, 'Authenticator'), h('button', { class: 'primary', onclick: () => addTotp(body) }, icon('plus'), 'Add')),
    items.length ? h('div', { class: 'stack', style: { marginTop: '.8rem' } }, items.sort((a, b) => a.issuer.localeCompare(b.issuer)).map((it) => {
      const code = h('div', { class: 'totp-code', role: 'button', tabindex: 0, title: 'Click to copy', onclick: () => copyText(code.dataset.raw || '', { label: 'Code copied', clearAfterSec: 30 }) }, '------'); const t = h('span', { class: 'muted small' });
      rows.set(it.id, { code, t });
      return h('div', { class: 'totp-card' }, h('div', { class: 'grow' }, h('strong', {}, it.issuer || it.account), ' ', it.issuer && h('span', { class: 'muted small' }, it.account), code), t,
        h('button', { class: 'icon-btn', 'aria-label': 'Delete', onclick: async () => { if (await confirmDialog('Delete authenticator entry', `Delete ${it.issuer || it.account}? Make sure you can still sign in without it.`, { danger: true, confirmLabel: 'Delete' })) { await call({ type: 'remove', id: it.id }); viewCodes(body); } } }, icon('trash', 16)));
    })) : emptyState('No authenticator accounts', 'Add one by scanning a QR code shown on a website, or by typing the secret key.'));
  if (items.length) { tick(); timers.push(setInterval(tick, 1000)); }
}
function addTotp(body) {
  const issuer = h('input', { placeholder: 'e.g. GitHub', autofocus: true }); const account = h('input'); const secret = h('input', { class: 'mono', autocomplete: 'off', placeholder: 'Base32 secret' });
  const uri = h('input', { class: 'mono', placeholder: 'or paste an otpauth:// link' });
  let extra = { period: 30, digits: 6, algorithm: 'SHA1' };
  const apply = (text) => { const p = parseOtpauth(text); issuer.value = p.issuer; account.value = p.account; secret.value = p.secret; extra = { period: p.period, digits: p.digits, algorithm: p.algorithm }; };
  const err = h('div', { class: 'notice danger', hidden: true });
  const fail = (m) => { err.textContent = m; err.hidden = false; };
  uri.addEventListener('change', () => { try { apply(uri.value); err.hidden = true; } catch (e) { fail(e.message); } });
  fill(body, h('h2', {}, 'Add authenticator account'), err,
    h('button', { style: { width: '100%', justifyContent: 'center', marginBottom: '.8rem' }, onclick: async () => { try { apply(await scanPageForQr()); err.hidden = true; toast('QR code read', 'success'); } catch (e) { fail(e.message); } } }, icon('qr'), 'Scan QR code on this page'),
    field('Setup link', uri), field('Issuer', issuer), field('Account', account), field('Secret key', secret),
    h('div', { class: 'row end' }, h('button', { onclick: () => viewCodes(body) }, 'Cancel'), h('button', { class: 'primary', onclick: async () => {
      try { const sec = secret.value.replace(/\s/g, '').toUpperCase(); base32Decode(sec); if (!issuer.value.trim() && !account.value.trim()) throw new Error('Enter an issuer or account'); const data = { issuer: issuer.value.trim(), account: account.value.trim(), secret: sec, ...extra, group: '', tags: [], favorite: false }; await generateTOTP(data); await call({ type: 'save', kind: 'totp', data }); viewCodes(body); } catch (e) { fail(e.message); }
    } }, 'Save')));
}

// ----- generator -----
async function viewGenerate(body) {
  const o = { mode: 'password', length: 20, words: 5, symbols: true, numbers: true };
  const out = h('input', { readOnly: true, class: 'mono', 'aria-label': 'Generated password' }); const meter = h('div'); const opts = h('div');
  const gen = () => { out.value = o.mode === 'password' ? generatePassword({ length: o.length, symbols: o.symbols, numbers: o.numbers }) : generatePassphrase({ words: o.words }); fill(meter, strengthBar(estimateStrength(out.value))); };
  const draw = () => fill(opts, h('div', { class: 'row', style: { margin: '.6rem 0' } }, ['password', 'passphrase'].map((m) => h('button', { class: o.mode === m ? 'primary' : '', onclick: () => { o.mode = m; draw(); gen(); } }, m === 'password' ? 'Password' : 'Passphrase'))),
    o.mode === 'password' ? [field(`Length: ${o.length}`, h('input', { type: 'range', min: 8, max: 64, value: o.length, oninput: (e) => { o.length = +e.target.value; e.target.closest('label').querySelector('.label').textContent = `Length: ${o.length}`; gen(); } })),
      h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: o.numbers, onchange: (e) => { o.numbers = e.target.checked; gen(); } }), 'Numbers'), h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: o.symbols, onchange: (e) => { o.symbols = e.target.checked; gen(); } }), 'Symbols')]
      : field(`Words: ${o.words}`, h('input', { type: 'range', min: 3, max: 10, value: o.words, oninput: (e) => { o.words = +e.target.value; e.target.closest('label').querySelector('.label').textContent = `Words: ${o.words}`; gen(); } })));
  fill(body, h('h2', {}, 'Generator'), h('div', { class: 'row', style: { flexWrap: 'nowrap' } }, h('div', { class: 'grow' }, out), h('button', { class: 'icon-btn', 'aria-label': 'Regenerate', onclick: gen }, icon('refresh')), h('button', { class: 'icon-btn', 'aria-label': 'Copy', onclick: () => copyText(out.value, { label: 'Password copied', clearAfterSec: 30 }) }, icon('copy'))), meter, opts);
  draw(); gen();
}

// ----- settings -----
async function viewSettings(body) {
  const st = await call({ type: 'state' });
  const sy = st.sync || {};
  const sel = (opts, val, fn) => h('select', { onchange: (e) => fn(e.target.value) }, opts.map(([v, l]) => h('option', { value: v, selected: String(v) === String(val) }, l)));
  fill(body, h('h2', {}, 'Settings'),
    h('div', { class: 'card' }, h('dl', { class: 'kv' }, h('dt', {}, 'Account'), h('dd', {}, st.email), h('dt', {}, 'Server'), h('dd', {}, st.serverUrl), h('dt', {}, 'Sync'), h('dd', {}, sy.syncing ? pill('syncing', 'accent') : sy.error ? pill(sy.offline ? 'offline' : 'error', 'danger') : pill('up to date', 'ok'), sy.pending ? pill(`${sy.pending} pending`, 'warn') : null), h('dt', {}, 'Last sync'), h('dd', {}, sy.lastSyncAt ? new Date(sy.lastSyncAt).toLocaleString() : 'never')),
      sy.conflicts > 0 && h('div', { class: 'notice warn' }, `${sy.conflicts} sync conflict(s): resolve them in the web app.`),
      h('div', { class: 'row' }, h('button', { onclick: async (e) => { e.currentTarget.disabled = true; const r = await call({ type: 'sync' }); r.error ? toast(r.offline ? 'Offline: changes will sync later' : r.error, 'error') : toast('Synced', 'success'); viewSettings(body); } }, icon('sync', 16), 'Sync now'), h('button', { onclick: async () => { await call({ type: 'lock' }); refresh(); } }, icon('lock', 16), 'Lock now'))),
    h('div', { class: 'card' }, field('Lock after inactivity', sel([[0, 'Never'], [1, '1 minute'], [5, '5 minutes'], [15, '15 minutes'], [30, '30 minutes'], [60, '1 hour']], st.settings.autoLockMinutes, async (v) => { await call({ type: 'vaultSettings', patch: { autoLockMinutes: +v } }); }), 'Shared with your other devices.'),
      h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: st.ext.savePrompts, onchange: (e) => call({ type: 'extSettings', patch: { savePrompts: e.target.checked } }) }), 'Offer to save and update logins after I sign in to websites'),
      st.ext.neverSave.length > 0 && h('div', {}, h('div', { class: 'hint' }, 'Never ask to save on:'), h('div', { class: 'tags' }, st.ext.neverSave.map((d) => h('button', { onclick: async () => { await call({ type: 'extSettings', patch: { neverSave: st.ext.neverSave.filter((x) => x !== d) } }); viewSettings(body); } }, `${d} ✕`))))),
    h('div', { class: 'row' }, h('a', { class: 'btn', href: st.serverUrl, target: '_blank', rel: 'noopener noreferrer' }, icon('external', 16), 'Open web app'), h('button', { class: 'danger', onclick: async () => { if (await confirmDialog('Sign out', 'Sign out of this browser? The local encrypted copy is removed.', { confirmLabel: 'Sign out' })) { await call({ type: 'logout' }); refresh(); } } }, icon('logout', 16), 'Sign out')),
    h('p', { class: 'muted small' }, `Vybrium extension v${st.version}`));
}

refresh();
