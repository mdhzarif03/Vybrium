import { h, icon, modal, field, toast, copyText, confirmDialog, emptyState, debounce, strengthBar, pill, ago, fmtDate, fill } from '../ui.js';
import { CATEGORIES } from '/shared/vault.js';
import { estimateStrength } from '/shared/strength.js';
import { analyzeVault } from '/shared/security-analysis.js';
import { parseUrl, displayDomain } from '/shared/urlmatch.js';
import { generatorPanel } from './generator.js';
import { generateTOTP } from '/shared/totp.js';
import { formatCode, ring } from './authenticator.js';

const colorFor = (str) => { let x = 0; for (const c of str) x = (x * 31 + c.charCodeAt(0)) >>> 0; return `hsl(${x % 360} 55% 42%)`; };
export const avatar = (name) => h('div', { class: 'avatar', style: { background: colorFor(name || '?') }, 'aria-hidden': 'true' }, (name || '?').trim().charAt(0).toUpperCase());
const safeHref = (u) => { const p = parseUrl(u); return p ? p.href : null; };

/** Add/edit a login. Resolves with the saved item or undefined. */
export function editLogin(app, existing, prefill = {}) {
  const v = app.vault;
  const e = { name: '', urls: [''], username: '', email: '', password: '', notes: '', folderId: '', category: 'General', tags: [], favorite: false, critical: false, totpId: '', recoveryEmails: [], recoveryPhone: '', recoveryAccountIds: [], extra: [], passwordReminderDays: null, ...prefill, ...existing };
  if (!e.urls?.length) e.urls = [''];
  return modal({
    title: existing ? 'Edit login' : 'New login',
    wide: true,
    render: (close) => {
      const err = h('div', { class: 'notice danger', hidden: true, role: 'alert' });
      const name = h('input', { value: e.name, autofocus: !existing, maxlength: 120 });
      const urls = h('div', { class: 'stack' });
      const urlInputs = [];
      const addUrl = (val = '') => { const i = h('input', { value: val, placeholder: 'https://example.com/login', inputmode: 'url' }); urlInputs.push(i); urls.append(i); };
      e.urls.forEach(addUrl);
      const username = h('input', { value: e.username, autocomplete: 'off' });
      const email = h('input', { type: 'email', value: e.email, autocomplete: 'off', placeholder: 'Email used for this account' });
      const pw = h('input', { type: 'password', value: e.password, class: 'mono', autocomplete: 'new-password', spellcheck: 'false' });
      const meter = h('div');
      const updMeter = () => fill(meter, pw.value ? strengthBar(estimateStrength(pw.value, [name.value, username.value, email.value])) : '');
      pw.addEventListener('input', updMeter); updMeter();
      const genBox = h('div', { hidden: true, class: 'card', style: { marginBottom: '.9rem' } });
      const toggle = h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Show password', onclick: () => { pw.type = pw.type === 'password' ? 'text' : 'password'; } }, icon('eye'));
      const gen = h('button', { type: 'button', onclick: () => { genBox.hidden = !genBox.hidden; if (!genBox.hidden) fill(genBox, generatorPanel(app, { onUse: (p) => { pw.value = p; pw.type = 'text'; updMeter(); genBox.hidden = true; } })); } }, icon('wand'), 'Generate');
      const notes = h('textarea', { maxlength: 10000 }, e.notes || '');
      const folder = h('select', {}, h('option', { value: '' }, 'No folder'), v.folders().map((f) => h('option', { value: f.id, selected: f.id === e.folderId }, f.name)));
      const cat = h('select', {}, CATEGORIES.map((c) => h('option', { value: c, selected: c === e.category }, c)));
      const tags = h('input', { value: (e.tags || []).join(', '), placeholder: 'work, shared, ...', list: 'tag-list' });
      const tagList = h('datalist', { id: 'tag-list' }, v.tags().map((t) => h('option', { value: t })));
      const totp = h('select', {}, h('option', { value: '' }, 'None'), v.totps().map((t) => h('option', { value: t.id, selected: t.id === e.totpId }, `${t.issuer || ''} ${t.account || ''}`.trim())));
      const fav = h('input', { type: 'checkbox', checked: e.favorite });
      const crit = h('input', { type: 'checkbox', checked: e.critical });
      const recEmails = h('input', { value: (e.recoveryEmails || []).join(', '), placeholder: 'backup@example.com' });
      const recPhone = h('input', { value: e.recoveryPhone || '', placeholder: '+8801XXXXXXXXX', inputmode: 'tel' });
      const others = v.logins().filter((l) => l.id !== existing?.id).sort((a, b) => (a.name || '').localeCompare(b.name || ''));
      const recAcc = h('select', { multiple: true, size: Math.min(6, Math.max(3, others.length)), 'aria-label': 'Recovery accounts' }, others.map((l) => h('option', { value: l.id, selected: (e.recoveryAccountIds || []).includes(l.id) }, l.name || displayDomain(l.urls?.[0]) || 'Untitled')));
      const reminder = h('select', {}, [['', 'Use default'], ['0', 'Never'], ['30', '30 days'], ['90', '90 days'], ['180', '180 days'], ['365', '1 year']].map(([val, l]) => h('option', { value: val, selected: String(e.passwordReminderDays ?? '') === val }, l)));
      const extra = h('div', { class: 'stack' });
      const extraRows = [];
      const addExtra = (f = { label: '', value: '', hidden: false }) => {
        const label = h('input', { value: f.label, placeholder: 'Label (e.g. Security answer)' });
        const value = h('input', { value: f.value, placeholder: 'Value', type: f.hidden ? 'password' : 'text' });
        const hid = h('input', { type: 'checkbox', checked: f.hidden, onchange: () => { value.type = hid.checked ? 'password' : 'text'; } });
        const row = h('div', { class: 'row' }, h('div', { class: 'grow' }, label), h('div', { class: 'grow' }, value), h('label', { class: 'check' }, hid, 'hide'), h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Remove field', onclick: () => { row.remove(); extraRows.splice(extraRows.indexOf(entry), 1); } }, icon('x')));
        const entry = { label, value, hid };
        extraRows.push(entry); extra.append(row);
      };
      (e.extra || []).forEach(addExtra);

      const save = async () => {
        try {
          if (!name.value.trim() && !urlInputs.some((i) => i.value.trim())) throw new Error('Give the login a name or a website');
          const cleanUrls = urlInputs.map((i) => i.value.trim()).filter(Boolean).map((u) => { const p = parseUrl(u); if (!p) throw new Error(`"${u}" is not a valid http(s) address`); return p.href; });
          const data = {
            ...existing, name: name.value.trim() || displayDomain(cleanUrls[0]), urls: cleanUrls, username: username.value.trim(), email: email.value.trim(), password: pw.value, notes: notes.value,
            folderId: folder.value, category: cat.value, tags: tags.value.split(',').map((t) => t.trim()).filter(Boolean), favorite: fav.checked, critical: crit.checked, totpId: totp.value,
            recoveryEmails: recEmails.value.split(',').map((t) => t.trim().toLowerCase()).filter(Boolean), recoveryPhone: recPhone.value.trim(),
            recoveryAccountIds: [...recAcc.selectedOptions].map((o) => o.value), passwordReminderDays: reminder.value === '' ? null : Number(reminder.value),
            extra: extraRows.map((r) => ({ label: r.label.value.trim(), value: r.value.value, hidden: r.hid.checked })).filter((r) => r.label || r.value),
          };
          delete data.url;
          const saved = await v.save('login', data, existing?.id);
          close(saved);
        } catch (ex) { err.textContent = ex.message; err.hidden = false; err.scrollIntoView({ block: 'nearest' }); }
      };
      return h('div', { class: 'modal-body' }, err,
        h('div', { class: 'grid cols-2' }, field('Name', name), field('Category', cat)),
        h('div', { class: 'field' }, h('span', { class: 'label' }, 'Website(s)'), urls, h('div', {}, h('button', { type: 'button', class: 'ghost', onclick: () => addUrl() }, icon('plus'), 'Add another address'))),
        h('div', { class: 'grid cols-2' }, field('Username', username), field('Email', email)),
        h('div', { class: 'field' }, h('span', { class: 'label' }, 'Password'), h('div', { class: 'row', style: { flexWrap: 'nowrap' } }, h('div', { class: 'grow' }, pw), toggle, gen), meter), genBox,
        field('Authenticator (2FA code)', totp, 'Link a saved authenticator entry to show its code with this login.'),
        h('div', { class: 'grid cols-2' }, field('Folder', folder), field('Tags', tags)), tagList,
        field('Notes', notes),
        h('details', {}, h('summary', { class: 'label' }, 'Additional fields'), h('div', { style: { marginTop: '.6rem' } }, extra, h('button', { type: 'button', class: 'ghost', onclick: () => addExtra() }, icon('plus'), 'Add field'))),
        h('details', { open: !!(e.recoveryEmails?.length || e.recoveryPhone || e.recoveryAccountIds?.length) }, h('summary', { class: 'label' }, 'Account recovery (used by the Digital identity map)'),
          h('div', { style: { marginTop: '.6rem' } }, field('Recovery email address(es)', recEmails, 'Comma separated.'), field('Recovery phone', recPhone), field('Recovered through these accounts', recAcc, 'Hold Ctrl/Cmd to select several.'))),
        h('div', { class: 'grid cols-2', style: { marginTop: '.8rem' } }, field('Remind me to change the password', reminder),
          h('div', {}, h('label', { class: 'check' }, fav, 'Favorite'), h('label', { class: 'check' }, crit, 'Mark as a critical account'))),
        h('div', { class: 'row end sticky-actions' }, h('button', { onclick: () => close(undefined) }, 'Cancel'), h('button', { class: 'primary', onclick: save }, 'Save')));
    },
  });
}

function editFolder(app, existing) {
  return modal({
    title: existing ? 'Rename folder' : 'New folder',
    render: (close) => {
      const name = h('input', { value: existing?.name || '', autofocus: true, maxlength: 60 });
      const go = async () => { if (!name.value.trim()) return; await app.vault.save('folder', { ...existing, name: name.value.trim() }, existing?.id); close(true); };
      name.addEventListener('keydown', (ev) => ev.key === 'Enter' && go());
      return h('div', { class: 'modal-body' }, field('Folder name', name), h('div', { class: 'row end' }, h('button', { onclick: () => close(false) }, 'Cancel'), h('button', { class: 'primary', onclick: go }, 'Save')));
    },
  });
}

function editPasskey(app, existing) {
  const e = { rpId: '', rpName: '', username: '', credentialId: '', createdOn: '', syncedElsewhere: false, loginId: '', notes: '', ...existing };
  return modal({
    title: existing ? 'Edit passkey record' : 'Add passkey record',
    render: (close) => {
      const rp = h('input', { value: e.rpId, autofocus: true, placeholder: 'example.com' });
      const rpName = h('input', { value: e.rpName, placeholder: 'Display name' });
      const user = h('input', { value: e.username });
      const cred = h('input', { value: e.credentialId, class: 'mono', placeholder: 'Optional reference' });
      const on = h('input', { value: e.createdOn, placeholder: 'e.g. iPhone, Windows Hello, YubiKey' });
      const synced = h('input', { type: 'checkbox', checked: e.syncedElsewhere });
      const login = h('select', {}, h('option', { value: '' }, 'None'), app.vault.logins().map((l) => h('option', { value: l.id, selected: l.id === e.loginId }, l.name)));
      const notes = h('textarea', {}, e.notes || '');
      const go = async () => {
        if (!rp.value.trim()) return toast('Enter the website the passkey belongs to', 'error');
        await app.vault.save('passkey', { ...existing, rpId: rp.value.trim().toLowerCase(), rpName: rpName.value.trim(), username: user.value.trim(), credentialId: cred.value.trim(), createdOn: on.value.trim(), syncedElsewhere: synced.checked, loginId: login.value, notes: notes.value }, existing?.id);
        close(true);
      };
      return h('div', { class: 'modal-body' },
        h('div', { class: 'notice' }, 'Vybrium records which of your accounts use passkeys and where they live. The passkey private keys stay in your device, browser or security key; Vybrium does not store or fill them.'),
        field('Website (relying party)', rp), field('Display name', rpName), field('Username / account', user), field('Where is it stored?', on), field('Credential reference', cred),
        h('label', { class: 'check' }, synced, 'Synced across devices by its provider (e.g. iCloud Keychain, Google Password Manager)'),
        field('Linked login', login), field('Notes', notes),
        h('div', { class: 'row end' }, h('button', { onclick: () => close(false) }, 'Cancel'), h('button', { class: 'primary', onclick: go }, 'Save')));
    },
  });
}

export default function (app, { params }) {
  const v = app.vault;
  const st = { filter: { type: 'all' }, sort: 'name', q: '', selected: null, breach: null };
  const filtersEl = h('div', { class: 'card filters' });
  const listEl = h('div', { class: 'card', style: { padding: '.5rem' } });
  const detailEl = h('div', { class: 'card' });
  const search = h('input', { type: 'search', placeholder: 'Search vault', 'aria-label': 'Search vault', oninput: debounce((ev) => { st.q = ev.target.value; drawList(); }, 120) });
  const sort = h('select', { 'aria-label': 'Sort', onchange: (ev) => { st.sort = ev.target.value; drawList(); } }, [['name', 'Name'], ['recent', 'Recently changed'], ['created', 'Newest'], ['oldpw', 'Oldest password']].map(([val, l]) => h('option', { value: val }, l)));
  let analysis = null;
  let totpTimer = null;

  const matches = (l) => {
    const f = st.filter;
    if (f.type === 'fav' && !l.favorite) return false;
    if (f.type === 'folder' && l.folderId !== f.value) return false;
    if (f.type === 'nofolder' && l.folderId) return false;
    if (f.type === 'category' && (l.category || 'General') !== f.value) return false;
    if (f.type === 'tag' && !(l.tags || []).includes(f.value)) return false;
    if (f.type === 'issue' && !(analysis.status.get(l.id)?.issues || []).includes(f.value)) return false;
    if (st.q) {
      const hay = [l.name, ...(l.urls || []), l.username, l.email, ...(l.tags || []), l.notes].join(' ').toLowerCase();
      if (!st.q.toLowerCase().split(/\s+/).every((w) => hay.includes(w))) return false;
    }
    return true;
  };

  function drawFilters() {
    const logins = v.logins();
    const count = (fn) => logins.filter(fn).length;
    const btn = (label, f, n, ic) => h('button', { 'aria-pressed': String(st.filter.type === f.type && st.filter.value === f.value), onclick: () => { st.filter = f; st.selected = null; draw(); } }, ic && icon(ic, 16), h('span', { class: 'grow', style: { textAlign: 'left' } }, label), n !== undefined && h('span', { class: 'muted small' }, n));
    const cats = [...new Set(logins.map((l) => l.category || 'General'))].sort();
    fill(filtersEl, 
      h('button', { class: 'primary', style: { width: '100%', justifyContent: 'center', marginBottom: '.6rem' }, onclick: async () => { const x = await editLogin(app, null); if (x) { st.selected = x.id; draw(); } } }, icon('plus'), 'New login'),
      btn('All logins', { type: 'all' }, logins.length, 'key'), btn('Favorites', { type: 'fav' }, count((l) => l.favorite), 'star'),
      h('h3', {}, 'Folders'),
      v.folders().map((f) => h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: 0 } }, h('div', { class: 'grow' }, btn(f.name, { type: 'folder', value: f.id }, count((l) => l.folderId === f.id), 'folder')),
        h('button', { class: 'icon-btn', 'aria-label': `Rename ${f.name}`, onclick: () => editFolder(app, f) }, icon('edit', 14)),
        h('button', { class: 'icon-btn', 'aria-label': `Delete ${f.name}`, onclick: async () => { if (await confirmDialog('Delete folder', `Delete "${f.name}"? Logins inside it are kept and moved to "No folder".`, { danger: true, confirmLabel: 'Delete folder' })) { for (const l of logins.filter((x) => x.folderId === f.id)) await v.save('login', { ...l, folderId: '' }, l.id); await v.remove(f.id); if (st.filter.value === f.id) st.filter = { type: 'all' }; } } }, icon('trash', 14)))),
      btn('No folder', { type: 'nofolder' }, count((l) => !l.folderId)),
      h('button', { class: 'ghost', style: { width: '100%' }, onclick: () => editFolder(app) }, icon('plus', 14), 'New folder'),
      h('h3', {}, 'Categories'), cats.map((c) => btn(c, { type: 'category', value: c }, count((l) => (l.category || 'General') === c))),
      v.tags().length > 0 && h('h3', {}, 'Tags'), v.tags().map((t) => btn('#' + t, { type: 'tag', value: t }, count((l) => (l.tags || []).includes(t)), 'tag')),
      h('h3', {}, 'Needs attention'),
      [['weak', 'Weak passwords'], ['reused', 'Reused passwords'], ['old', 'Due for update'], ['duplicate', 'Duplicates']].map(([k, l]) => btn(l, { type: 'issue', value: k }, analysis.totals[k === 'old' ? 'old' : k === 'duplicate' ? 'duplicates' : k], 'warn')),
      h('h3', {}, 'Other'),
      btn('Passkeys', { type: 'passkeys' }, v.passkeys().length, 'passkey'));
  }

  function drawList() {
    if (st.filter.type === 'passkeys') return drawPasskeys();
    const rows = v.logins().filter(matches);
    const key = { name: (a, b) => (a.name || '').localeCompare(b.name || ''), recent: (a, b) => (b.updatedAt || '').localeCompare(a.updatedAt || ''), created: (a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''), oldpw: (a, b) => (a.passwordUpdatedAt || '').localeCompare(b.passwordUpdatedAt || '') }[st.sort];
    rows.sort((a, b) => (st.sort === 'name' ? (b.favorite ? 1 : 0) - (a.favorite ? 1 : 0) : 0) || key(a, b));
    const ul = h('ul', { class: 'list', role: 'listbox', 'aria-label': 'Logins' }, rows.map((l) => {
      const issues = analysis.status.get(l.id)?.issues || [];
      const li = h('li', { role: 'option', tabindex: 0, 'aria-selected': String(st.selected === l.id), onclick: () => { st.selected = l.id; drawList(); drawDetail(); } },
        avatar(l.name), h('div', { class: 'grow' }, h('div', { class: 'name' }, l.favorite && '★ ', l.name), h('div', { class: 'sub' }, l.username || l.email || displayDomain(l.urls?.[0]) || '')),
        issues.some((i) => ['weak', 'reused', 'breached'].includes(i)) && h('span', { title: issues.join(', '), style: { color: 'var(--warn)' } }, icon('warn', 16)));
      li.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') li.click(); });
      return li;
    }));
    fill(listEl, h('div', { class: 'row', style: { padding: '.4rem' } }, h('div', { class: 'grow' }, search), sort), rows.length ? ul : emptyState(v.logins().length ? 'Nothing matches' : 'Your vault is empty', v.logins().length ? 'Try a different search or filter.' : 'Save your first login to get started. You can also import from a CSV file under Settings.'));
  }

  function drawPasskeys() {
    const rows = v.passkeys().sort((a, b) => a.rpId.localeCompare(b.rpId));
    fill(listEl, h('div', { class: 'row between', style: { padding: '.4rem' } }, h('strong', {}, 'Passkeys'), h('button', { onclick: () => editPasskey(app) }, icon('plus'), 'Add record')),
      rows.length ? h('ul', { class: 'list' }, rows.map((p) => h('li', { onclick: () => { st.selected = p.id; drawDetail(); } }, avatar(p.rpName || p.rpId), h('div', { class: 'grow' }, h('div', { class: 'name' }, p.rpName || p.rpId), h('div', { class: 'sub' }, p.username || p.rpId)), p.syncedElsewhere && pill('synced', 'ok'))))
        : emptyState('No passkey records', 'Track which accounts use passkeys and where they are stored.'));
  }

  const row = (label, content) => [h('dt', {}, label), h('dd', {}, content)];
  const copyBtn = (text, label) => h('button', { class: 'icon-btn', 'aria-label': `Copy ${label}`, title: `Copy ${label}`, onclick: () => copyText(text, { label: `${label} copied`, clearAfterSec: label === 'username' || label === 'email' ? 0 : v.settings().clipboardClearSeconds }) }, icon('copy', 16));
  function secretRow(label, value) {
    const span = h('span', { class: 'secret' }, '••••••••••');
    let shown = false;
    return row(label, [span, h('button', { class: 'icon-btn', 'aria-label': 'Show or hide', onclick: (ev) => { shown = !shown; span.textContent = shown ? value : '••••••••••'; fill(ev.currentTarget, icon(shown ? 'eyeoff' : 'eye', 16)); } }, icon('eye', 16)), copyBtn(value, label.toLowerCase())]);
  }

  async function drawDetail() {
    clearInterval(totpTimer);
    const item = st.selected && v.get(st.selected);
    if (!item) { fill(detailEl, emptyState('Select an item', 'Choose a login on the left to see its details.')); return; }
    if (item.kind === 'passkey') {
      fill(detailEl, h('div', { class: 'row between' }, h('h2', {}, item.rpName || item.rpId), h('div', { class: 'row' }, h('button', { onclick: () => editPasskey(app, item) }, icon('edit'), 'Edit'), h('button', { class: 'danger', onclick: async () => { if (await confirmDialog('Delete passkey record', 'This only removes the record from Vybrium; the passkey itself is not deleted from the website or your device.', { danger: true, confirmLabel: 'Delete' })) { await v.remove(item.id); st.selected = null; } } }, icon('trash')))),
        h('dl', { class: 'kv' }, row('Website', item.rpId), item.username && row('Account', item.username), item.createdOn && row('Stored on', item.createdOn), row('Synced by provider', item.syncedElsewhere ? 'Yes' : 'No / unknown'), item.credentialId && row('Reference', h('span', { class: 'mono' }, item.credentialId)), item.loginId && v.get(item.loginId) && row('Linked login', v.get(item.loginId).name), item.notes && row('Notes', item.notes)));
      return;
    }
    const strength = item.password ? estimateStrength(item.password, [item.name, item.username, item.email]) : null;
    const issues = analysis.status.get(item.id)?.issues || [];
    const folder = item.folderId && v.get(item.folderId);
    const linkedTotp = item.totpId && v.get(item.totpId);
    const passkeys = v.passkeys().filter((p) => p.loginId === item.id);
    const totpCode = h('span', { class: 'totp-code', style: { fontSize: '1.2rem' } }, '------');
    const totpRing = linkedTotp ? ring(linkedTotp) : null;
    fill(detailEl, 
      h('div', { class: 'row between' },
        h('div', { class: 'row' }, avatar(item.name), h('div', {}, h('h2', { style: { margin: 0 } }, item.name), h('div', { class: 'muted small' }, [item.category, folder && `in ${folder.name}`].filter(Boolean).join(' · ')))),
        h('div', { class: 'row' },
          h('button', { class: `icon-btn ${item.favorite ? 'on' : ''}`, 'aria-label': 'Favorite', onclick: () => v.save('login', { ...item, favorite: !item.favorite }, item.id) }, icon('star')),
          h('button', { onclick: () => editLogin(app, item) }, icon('edit'), 'Edit'),
          h('button', { class: 'danger', onclick: async () => { if (await confirmDialog('Delete login', `Delete "${item.name}"? This removes it from all your devices.`, { danger: true, confirmLabel: 'Delete' })) { await v.remove(item.id); st.selected = null; } } }, icon('trash')))),
      issues.length > 0 && h('div', { class: 'tags', style: { margin: '.7rem 0' } }, issues.map((i) => pill({ weak: 'Weak password', reused: 'Reused password', old: 'Due for update', duplicate: 'Duplicate', 'insecure-url': 'Not https', breached: 'Found in breach' }[i] || i, i === 'old' || i === 'duplicate' ? 'warn' : 'danger'))),
      h('dl', { class: 'kv', style: { marginTop: '1rem' } },
        (item.urls || []).map((u, i) => row(i ? '' : 'Website', [h('span', {}, displayDomain(u) || u), safeHref(u) && h('a', { class: 'icon-btn btn', href: safeHref(u), target: '_blank', rel: 'noopener noreferrer', 'aria-label': 'Open website' }, icon('external', 16))])),
        item.username && row('Username', [item.username, copyBtn(item.username, 'username')]),
        item.email && row('Email', [item.email, copyBtn(item.email, 'email')]),
        item.password && secretRow('Password', item.password),
        item.password && row('Strength', strength && strengthBar(strength)),
        linkedTotp && row('2FA code', [totpRing, totpCode, h('button', { class: 'icon-btn', 'aria-label': 'Copy code', onclick: async () => copyText(await generateTOTP(linkedTotp), { label: 'Code copied', clearAfterSec: v.settings().clipboardClearSeconds }) }, icon('copy', 16))]),
        passkeys.length > 0 && row('Passkeys', passkeys.map((p) => pill(`${p.createdOn || 'passkey'}${p.syncedElsewhere ? ' (synced)' : ''}`, 'accent'))),
        (item.extra || []).map((f) => f.hidden ? secretRow(f.label || 'Field', f.value) : row(f.label || 'Field', [f.value, copyBtn(f.value, (f.label || 'field').toLowerCase())])),
        (item.tags || []).length > 0 && row('Tags', h('div', { class: 'tags' }, item.tags.map((t) => pill('#' + t)))),
        item.notes && row('Notes', h('span', { style: { whiteSpace: 'pre-wrap' } }, item.notes)),
        row('Password changed', `${ago(item.passwordUpdatedAt)} (${fmtDate(item.passwordUpdatedAt)})`), row('Last edited', ago(item.updatedAt))),
      (item.passwordHistory || []).length > 0 && h('details', { style: { marginTop: '1rem' } }, h('summary', {}, `Password history (${item.passwordHistory.length})`),
        h('dl', { class: 'kv', style: { marginTop: '.6rem' } }, item.passwordHistory.map((p) => secretRow(ago(p.changedAt), p.password)))));
    if (linkedTotp) {
      const t = async () => { totpRing.update(); totpCode.textContent = formatCode(await generateTOTP(linkedTotp)); };
      t(); totpTimer = setInterval(t, 1000);
    }
  }

  function draw() { analysis = analyzeVault(v.logins(), { defaultReminderDays: v.settings().defaultReminderDays, breached: st.breach || new Map() }); drawFilters(); drawList(); drawDetail(); }
  draw();
  if (params.id) { st.selected = params.id; drawList(); drawDetail(); }
  const unsub = app.on((ev) => { if (['vault:change', 'vault:synced', 'vault:load'].includes(ev)) draw(); });

  const onSlash = (e) => { if (e.key === '/' && !/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName) && !document.querySelector('.backdrop')) { e.preventDefault(); search.focus(); } };
  document.addEventListener('keydown', onSlash);
  return { el: h('div', {}, h('div', { class: 'page-head' }, h('h1', {}, 'Password vault')), h('div', { class: 'split' }, filtersEl, listEl, detailEl)), cleanup: () => { document.removeEventListener('keydown', onSlash); unsub(); clearInterval(totpTimer); } };
}
