import { h, icon, pill, ago, fmtDate, confirmDialog, modal, field, emptyState, fill } from '../ui.js';

const TYPE = { web: 'Web app', chrome: 'Chrome extension', firefox: 'Firefox extension', edge: 'Edge extension', other: 'Other' };

export default async function (app) {
  const root = h('div');
  let devices = []; let sessions = []; let error = null;
  async function load() {
    try { [{ devices }, { sessions }] = await Promise.all([app.api.devices(), app.api.sessions()]); error = null; } catch (e) { error = e.offline ? 'You are offline. Devices and sessions are managed on the server.' : e.message; }
    draw();
  }
  const run = (fn, ok) => async () => { try { await fn(); if (ok) app.toast(ok, 'success'); } catch (e) { app.toast(e.message, 'error'); } load(); };

  function draw() {
    const pendingApproval = devices.filter((d) => !d.approved);
    fill(root, 
      h('div', { class: 'page-head' }, h('h1', {}, 'Devices & sessions'), h('button', { class: 'danger', onclick: async () => { if (await confirmDialog('Sign out everywhere', 'This signs out every device, including this one. You will need your master password to sign in again.', { danger: true, confirmLabel: 'Sign out all' })) { try { await app.api.logoutAll(); } catch { /* ignore */ } app.logout({ remote: false, message: 'Signed out of all devices.' }); } } }, icon('logout'), 'Sign out of all devices')),
      error && h('div', { class: 'notice danger' }, error),
      pendingApproval.length > 0 && h('div', { class: 'notice warn' }, h('strong', {}, 'Waiting for approval: '), pendingApproval.map((d) => h('span', {}, d.name, ' ', h('button', { onclick: run(() => app.api.approveDevice(d.id), 'Device approved') }, 'Approve'), ' ', h('button', { class: 'danger', onclick: run(() => app.api.removeDevice(d.id), 'Device rejected') }, 'Reject'), ' '))),
      h('div', { class: 'card' }, h('h2', {}, 'Connected devices'),
        h('p', { class: 'muted small' }, 'Trusted devices stay signed in longer. Removing a device signs it out immediately.'),
        devices.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'table' }, h('thead', {}, h('tr', {}, ['Device', 'Type', 'Last active', 'IP', 'Sessions', ''].map((x) => h('th', {}, x)))),
          h('tbody', {}, devices.map((d) => h('tr', {}, h('td', {}, h('strong', {}, d.name), ' ', d.current && pill('this device', 'accent'), ' ', d.trusted && pill('trusted', 'ok'), !d.approved && pill('not approved', 'warn'), h('div', { class: 'muted small' }, `First seen ${fmtDate(d.firstSeen)}`)),
            h('td', {}, TYPE[d.type] || d.type), h('td', {}, ago(d.lastSeen)), h('td', { class: 'mono' }, d.lastIp || '-'), h('td', {}, String(d.activeSessions)),
            h('td', {}, h('div', { class: 'row', style: { flexWrap: 'nowrap' } },
              h('button', { onclick: run(() => app.api.updateDevice(d.id, { trusted: !d.trusted })) }, d.trusted ? 'Untrust' : 'Trust'),
              h('button', { onclick: async () => { const r = await modal({ title: 'Rename device', render: (close) => { const i = h('input', { value: d.name, autofocus: true }); i.addEventListener('keydown', (e) => e.key === 'Enter' && close(i.value)); return h('div', { class: 'modal-body' }, field('Name', i), h('div', { class: 'row end' }, h('button', { onclick: () => close(null) }, 'Cancel'), h('button', { class: 'primary', onclick: () => close(i.value) }, 'Save'))); } }); if (r && r.trim()) run(() => app.api.updateDevice(d.id, { name: r.trim() }))(); } }, 'Rename'),
              h('button', { class: 'danger', onclick: async () => { if (await confirmDialog('Remove device', `Remove "${d.name}"? It will be signed out and must sign in again.`, { danger: true, confirmLabel: 'Remove' })) { if (d.current) { try { await app.api.removeDevice(d.id); } catch { /* ignore */ } app.logout({ remote: false }); } else run(() => app.api.removeDevice(d.id), 'Device removed')(); } } }, 'Remove')))))))) : emptyState('No devices', '')),
      h('div', { class: 'card' }, h('h2', {}, 'Active sessions'),
        sessions.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'table' }, h('thead', {}, h('tr', {}, ['Device', 'Signed in', 'Last active', 'Expires', 'IP', ''].map((x) => h('th', {}, x)))),
          h('tbody', {}, sessions.map((s) => h('tr', {}, h('td', {}, s.deviceName || 'Unknown device', ' ', s.current && pill('this session', 'accent')), h('td', {}, fmtDate(s.createdAt)), h('td', {}, ago(s.lastSeen)), h('td', {}, fmtDate(s.expiresAt)), h('td', { class: 'mono' }, s.ip || '-'),
            h('td', {}, !s.current && h('button', { class: 'danger', onclick: run(() => app.api.revokeSession(s.id), 'Session signed out') }, icon('logout', 14), 'Sign out'))))))) : emptyState('No active sessions', '')));
  }
  await load();
  return root;
}
