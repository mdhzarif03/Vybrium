import { h, icon, pill, ago, fmtDate, confirmDialog, modal, field, downloadFile, emptyState, promptPassword, fill } from '../ui.js';
import { buildEncryptedExport, importEncryptedExport } from '/shared/flows.js';
import { parseUrl } from '/shared/urlmatch.js';

// ---- minimal RFC 4180 CSV parser (handles quotes, escaped quotes, CRLF, embedded newlines) ----
export function parseCsv(text) {
  const rows = []; let row = []; let cur = ''; let q = false;
  const t = text.replace(/^﻿/, '');
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) { if (c === '"') { if (t[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; }
    else if (c === '"') q = true;
    else if (c === ',') { row.push(cur); cur = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && t[i + 1] === '\n') i++; row.push(cur); cur = ''; if (row.some((x) => x !== '')) rows.push(row); row = []; }
    else cur += c;
  }
  row.push(cur); if (row.some((x) => x !== '')) rows.push(row);
  return rows;
}
const csvCell = (v) => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };

/** Maps common password-manager CSV exports (Chrome, Firefox, Bitwarden, 1Password, LastPass, generic) to login payloads. */
export function csvToLogins(text) {
  const rows = parseCsv(text);
  if (rows.length < 2) throw new Error('The file has no data rows');
  const head = rows[0].map((x) => x.trim().toLowerCase());
  const col = (...names) => head.findIndex((x) => names.includes(x));
  const iName = col('name', 'title', 'login_name'); const iUrl = col('url', 'login_uri', 'website', 'web site', 'login url'); const iUser = col('username', 'login_username', 'user', 'login');
  const iPass = col('password', 'login_password'); const iNote = col('note', 'notes', 'extra'); const iFolder = col('folder', 'grouping', 'group'); const iTotp = col('totp', 'login_totp');
  if (iPass < 0 || (iUrl < 0 && iName < 0)) throw new Error('Could not recognise the columns. Expected headers like name, url, username, password.');
  return rows.slice(1).map((r) => {
    const get = (i) => (i >= 0 ? (r[i] || '').trim() : '');
    const url = get(iUrl); const p = parseUrl(url); const user = get(iUser);
    return { name: get(iName) || (p ? p.hostname.replace(/^www\./, '') : 'Imported login'), urls: p ? [p.href] : [], username: /@/.test(user) ? user : user, email: /@/.test(user) ? user : '', password: get(iPass), notes: get(iNote), category: 'General', tags: ['imported'], _folder: get(iFolder), _totp: get(iTotp) };
  }).filter((l) => l.password || l.username || l.urls.length);
}

export default async function (app) {
  const v = app.vault;
  const root = h('div');
  let backups = []; let interval = 6; let error = null;
  async function load() { try { ({ backups, autoBackupIntervalHours: interval } = await app.api.backups()); error = null; } catch (e) { error = e.offline ? 'Offline: server backups unavailable.' : e.message; } draw(); }
  const act = (fn, ok) => async () => { try { await fn(); if (ok) app.toast(ok, 'success'); } catch (e) { app.toast(e.message, 'error', 6000); } load(); };
  const size = (n) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);

  async function doExport() {
    const pw = await promptPassword('Export encrypted backup', 'Enter your master password to confirm. The file stays encrypted with it; anyone with the file still needs that password.');
    if (!pw) return;
    const { unlockFlow } = await import('/shared/flows.js');
    try { await unlockFlow({ email: app.session.email, password: pw, kdfIterations: app.session.kdfIterations, protectedVaultKey: app.session.protectedVaultKey }); } catch { return app.toast('Incorrect master password', 'error'); }
    const file = buildEncryptedExport(v, { email: app.session.email, kdfIterations: app.session.kdfIterations, protectedVaultKey: app.session.protectedVaultKey });
    downloadFile(`vybrium-export-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(file));
    app.toast('Encrypted export downloaded', 'success');
  }
  function pickFile(accept, cb) { const i = h('input', { type: 'file', accept, hidden: true, onchange: async (e) => { const f = e.target.files[0]; if (f) { try { await cb(await f.text()); } catch (ex) { app.toast(ex.message, 'error', 7000); } } i.remove(); } }); document.body.append(i); i.click(); }
  async function doImportEncrypted() {
    pickFile('.json,application/json', async (text) => {
      let file; try { file = JSON.parse(text); } catch { throw new Error('Not a valid JSON file'); }
      const pw = await promptPassword('Import encrypted backup', `Enter the master password of the account that created this export${file.email ? ` (${file.email})` : ''}.`);
      if (!pw) return;
      const n = await importEncryptedExport(v, file, pw);
      app.toast(`Imported ${n} item${n === 1 ? '' : 's'}`, 'success');
      v.sync().catch(() => {});
    });
  }
  async function doImportCsv() {
    pickFile('.csv,text/csv', async (text) => {
      const logins = csvToLogins(text);
      if (!(await confirmDialog('Import logins', `Found ${logins.length} login${logins.length === 1 ? '' : 's'} in this file. They will be added to your vault (existing items are not changed) and tagged "imported". Delete the CSV afterwards: it contains your passwords in plain text.`, { confirmLabel: `Import ${logins.length}` }))) return;
      const folders = new Map(v.folders().map((f) => [f.name.toLowerCase(), f.id]));
      let n = 0;
      for (const l of logins) {
        const { _folder, _totp, ...data } = l;
        if (_folder) { if (!folders.has(_folder.toLowerCase())) folders.set(_folder.toLowerCase(), (await v.save('folder', { name: _folder })).id); data.folderId = folders.get(_folder.toLowerCase()); }
        if (_totp) { try { const { parseOtpauth } = await import('/shared/totp.js'); const p = parseOtpauth(_totp.startsWith('otpauth') ? _totp : `otpauth://totp/x?secret=${_totp}`); const t = await v.save('totp', { ...p, issuer: p.issuer || data.name }); data.totpId = t.id; } catch { /* skip unusable code */ } }
        await v.save('login', data); n++;
      }
      app.toast(`Imported ${n} logins`, 'success'); v.sync().catch(() => {});
    });
  }
  async function doExportCsv() {
    const pw = await promptPassword('Export plain-text CSV', 'WARNING: this file will contain your passwords UNENCRYPTED. Enter your master password to continue.');
    if (!pw) return;
    const { unlockFlow } = await import('/shared/flows.js');
    try { await unlockFlow({ email: app.session.email, password: pw, kdfIterations: app.session.kdfIterations, protectedVaultKey: app.session.protectedVaultKey }); } catch { return app.toast('Incorrect master password', 'error'); }
    const folders = new Map(v.folders().map((f) => [f.id, f.name]));
    const lines = [['name', 'url', 'username', 'password', 'note', 'folder', 'totp'].join(',')];
    for (const l of v.logins()) {
      const t = l.totpId && v.get(l.totpId);
      lines.push([l.name, l.urls?.[0] || '', l.username || l.email || '', l.password, l.notes, folders.get(l.folderId) || '', t ? `otpauth://totp/${encodeURIComponent(t.issuer + ':' + t.account)}?secret=${t.secret}&issuer=${encodeURIComponent(t.issuer)}&digits=${t.digits}&period=${t.period}&algorithm=${t.algorithm}` : ''].map(csvCell).join(','));
    }
    downloadFile('vybrium-logins-PLAINTEXT.csv', lines.join('\r\n'), 'text/csv');
    app.toast('Plain-text CSV downloaded. Delete it when you are done.', 'info', 8000);
  }

  function draw() {
    const st = v.status; const conflicts = v.conflicts();
    fill(root, 
      h('div', { class: 'page-head' }, h('h1', {}, 'Sync & backup'), h('button', { class: 'primary', disabled: st.syncing, onclick: () => v.sync().then(() => app.toast('Synced', 'success')).catch((e) => app.toast(e.offline ? 'Offline: changes are saved locally and will sync later' : e.message, 'error')).finally(load) }, icon('sync'), st.syncing ? 'Syncing...' : 'Sync now')),
      st.error && h('div', { class: 'notice danger' }, `Last sync failed: ${st.error}`),
      h('div', { class: 'card' }, h('h2', {}, 'Synchronization'),
        h('dl', { class: 'kv' },
          h('dt', {}, 'Status'), h('dd', {}, st.syncing ? pill('Syncing', 'accent') : st.error ? pill(st.offline ? 'Offline' : 'Error', 'danger') : pill('Up to date', 'ok')),
          h('dt', {}, 'Last synchronized'), h('dd', {}, st.lastSyncAt ? `${fmtDate(Date.parse(st.lastSyncAt))} (${ago(st.lastSyncAt)})` : 'never'),
          h('dt', {}, 'Changes waiting'), h('dd', {}, String(v.pendingCount())),
          h('dt', {}, 'Items in vault'), h('dd', {}, `${v.logins().length} logins, ${v.totps().length} authenticator, ${v.passkeys().length} passkey records`),
          h('dt', {}, 'Automatic sync'), h('dd', {}, h('label', { class: 'check', style: { margin: 0 } }, h('input', { type: 'checkbox', checked: v.settings().autoSync, onchange: (e) => v.saveSettings({ autoSync: e.target.checked }) }), 'Sync automatically (live updates + every minute)')),
          h('dt', {}, 'Conflict handling'), h('dd', {}, h('select', { 'aria-label': 'Conflict policy', onchange: (e) => v.saveSettings({ conflictPolicy: e.target.value }) }, [['keep-both', 'Keep both (my version becomes a copy)'], ['newest', 'Newest edit wins'], ['manual', 'Ask me']].map(([val, l]) => h('option', { value: val, selected: v.settings().conflictPolicy === val }, l)))))),
      conflicts.length > 0 && h('div', { class: 'card' }, h('h2', {}, `Conflicts to resolve (${conflicts.length})`), h('p', { class: 'muted small' }, 'This item was changed on another device while you edited it here.'),
        h('ul', { class: 'list' }, conflicts.map((c) => h('li', { style: { cursor: 'default' } }, h('div', { class: 'grow' }, h('div', { class: 'name' }, c.local?.name || c.local?.issuer || c.id), h('div', { class: 'sub' }, c.serverDeleted ? 'Deleted on another device' : 'Edited on another device')),
          h('button', { onclick: async () => { await v.resolveConflict(c.id, 'local'); v.sync().catch(() => {}); draw(); } }, 'Keep mine'), h('button', { onclick: async () => { await v.resolveConflict(c.id, 'remote'); draw(); } }, 'Use theirs'), h('button', { onclick: async () => { await v.resolveConflict(c.id, 'both'); v.sync().catch(() => {}); draw(); } }, 'Keep both'))))),
      h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h2', {}, 'Encrypted cloud backups'), h('button', { onclick: act(() => app.api.createBackup(), 'Backup created') }, icon('plus'), 'Back up now')),
        h('p', { class: 'muted small' }, `The server keeps snapshots of your encrypted vault (automatic at most every ${interval} hours when changes occur, plus the ones you make). Snapshots are ciphertext: they are only readable with your master password or recovery key. Restoring one replaces your vault contents on all devices.`),
        error && h('div', { class: 'notice' }, error),
        backups.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'table' }, h('thead', {}, h('tr', {}, ['Created', 'Type', 'Items', 'Size', ''].map((x) => h('th', {}, x)))),
          h('tbody', {}, backups.map((b) => h('tr', {}, h('td', {}, fmtDate(b.createdAt), h('div', { class: 'muted small' }, ago(b.createdAt))), h('td', {}, pill(b.kind, b.kind === 'manual' ? 'accent' : '')), h('td', {}, String(b.itemCount)), h('td', {}, size(b.size)),
            h('td', {}, h('div', { class: 'row', style: { flexWrap: 'nowrap' } },
              h('button', { onclick: async () => { if (await confirmDialog('Restore backup', `Replace your current vault with this snapshot from ${fmtDate(b.createdAt)}? A safety snapshot of the current state is taken first. Items added later will be removed on all devices.`, { confirmLabel: 'Restore', danger: true })) act(async () => { const r = await app.api.restoreBackup(b.id); await v.sync(); app.toast(`Restored ${r.restored}, removed ${r.removed}`, 'success'); })(); } }, 'Restore'),
              h('button', { onclick: act(async () => { const d = await app.api.downloadBackup(b.id); downloadFile(`vybrium-server-snapshot-${new Date(b.createdAt).toISOString().slice(0, 10)}.json`, JSON.stringify(d.snapshot)); }) }, icon('download', 14)),
              h('button', { class: 'icon-btn', 'aria-label': 'Delete backup', onclick: act(() => app.api.deleteBackup(b.id)) }, icon('trash', 14))))))))) : !error && emptyState('No backups yet', 'Backups appear after your first sync.')),
      h('div', { class: 'card' }, h('h2', {}, 'Manual backup & import'),
        h('div', { class: 'grid cols-2' },
          h('div', {}, h('h3', {}, 'Encrypted file'), h('p', { class: 'muted small' }, 'A portable copy of your vault, still encrypted with your master password.'), h('div', { class: 'row' }, h('button', { onclick: doExport }, icon('download'), 'Export'), h('button', { onclick: doImportEncrypted }, icon('upload'), 'Import'))),
          h('div', {}, h('h3', {}, 'CSV (other password managers)'), h('p', { class: 'muted small' }, 'Import logins from Chrome, Firefox, Bitwarden, 1Password, LastPass and similar. CSV files are NOT encrypted: delete them after use.'), h('div', { class: 'row' }, h('button', { onclick: doImportCsv }, icon('upload'), 'Import CSV'), h('button', { onclick: doExportCsv }, icon('download'), 'Export CSV (plain text)'))))));
  }
  await load();
  const unsub = app.on((ev) => { if (ev.startsWith('vault:')) draw(); });
  return { el: root, cleanup: unsub };
}
