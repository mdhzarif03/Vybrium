import { h, icon, pill, ago, fmtDate, emptyState, fill } from '../ui.js';

const TEXT = {
  account_created: () => 'Account created', email_verified: () => 'Email address verified',
  login: (d) => `Signed in${d.device ? ' on ' + d.device : ''}${d.newDevice ? ' (new device)' : ''}`,
  login_failed: (d) => `Failed sign-in attempt${d.device ? ' from ' + d.device : ''}`,
  logout: () => 'Signed out', logout_all: () => 'Signed out of all devices',
  session_revoked: () => 'A session was signed out remotely', device_removed: (d) => `Device removed${d.name ? ': ' + d.name : ''}`,
  device_trusted: (d) => `Device marked trusted${d.name ? ': ' + d.name : ''}`, device_untrusted: (d) => `Device no longer trusted${d.name ? ': ' + d.name : ''}`,
  device_renamed: (d) => `Device renamed${d.name ? ' to ' + d.name : ''}`, device_approved: () => 'A new device was approved',
  device_approval_requested: (d) => `New device waiting for approval${d.device ? ': ' + d.device : ''}`,
  password_changed: () => 'Master password changed', password_reset_requested: () => 'Master password reset requested',
  password_reset_recovered: () => 'Master password reset with recovery key', password_reset_wipe: () => 'Master password reset - vault erased',
  recovery_key_rotated: () => 'Recovery key regenerated', profile_updated: () => 'Profile or preferences updated',
  backup_created: () => 'Backup created', backup_restored: (d) => `Backup restored (${d.restored ?? 0} restored, ${d.removed ?? 0} removed)`, backup_downloaded: () => 'Backup downloaded',
  breach_check: (d) => `Breach check run (${d.exposed ?? 0} of ${d.addresses ?? 0} addresses exposed)`, reauth_failed: () => 'Failed password confirmation',
};
export const describeEvent = (e) => (TEXT[e.type] ? TEXT[e.type](e.detail || {}) : e.type.replace(/_/g, ' '));
const SEV = { high: 'danger', medium: 'warn', info: 'accent' };

export default async function (app) {
  const root = h('div');
  let events = []; let alerts = []; let more = true; let error = null;
  async function load(append = false) {
    try {
      const before = append && events.length ? events[events.length - 1].id : undefined;
      const [e, a] = await Promise.all([app.api.activity(50, before), append ? { alerts } : app.api.alerts()]);
      events = append ? [...events, ...e.events] : e.events; alerts = a.alerts; more = e.events.length === 50; error = null;
    } catch (ex) { error = ex.offline ? 'You are offline. Activity history is stored on the server.' : ex.message; }
    draw();
  }
  const draw = () => {
    fill(root, 
      h('div', { class: 'page-head' }, h('h1', {}, 'Activity & alerts'), alerts.some((a) => !a.read) && h('button', { onclick: async () => { await app.api.markAllAlertsRead(); load(); } }, icon('check'), 'Mark all read')),
      error && h('div', { class: 'notice danger' }, error),
      h('div', { class: 'card' }, h('h2', {}, 'Security alerts'),
        alerts.length ? h('ul', { class: 'list' }, alerts.map((a) => h('li', { style: { cursor: 'default', opacity: a.read ? 0.65 : 1 } }, pill(a.severity, SEV[a.severity] || ''), h('div', { class: 'grow' }, h('div', { class: 'name', style: { whiteSpace: 'normal' } }, a.title), a.body && h('div', { class: 'sub', style: { whiteSpace: 'normal' } }, a.body)), h('span', { class: 'muted small', title: fmtDate(a.ts) }, ago(a.ts)), !a.read && h('button', { class: 'icon-btn', 'aria-label': 'Mark read', onclick: async () => { await app.api.markAlertRead(a.id); load(); } }, icon('check', 16)))))
          : emptyState('No alerts', 'New-device sign-ins, breach findings and lockouts will appear here.')),
      h('div', { class: 'card' }, h('h2', {}, 'Login & account activity'),
        events.length ? [h('div', { class: 'table-wrap' }, h('table', { class: 'table' }, h('thead', {}, h('tr', {}, ['When', 'Event', 'IP address'].map((x) => h('th', {}, x)))),
          h('tbody', {}, events.map((e) => h('tr', {}, h('td', { title: fmtDate(e.ts) }, `${ago(e.ts)}`, h('div', { class: 'muted small' }, fmtDate(e.ts))), h('td', {}, e.type === 'login_failed' ? [pill('failed', 'danger'), ' '] : null, describeEvent(e)), h('td', { class: 'mono' }, e.ip || '-')))))),
          more && h('div', { class: 'row end' }, h('button', { onclick: () => load(true) }, 'Load more'))]
          : emptyState('No activity yet', 'Sign-ins and security-relevant changes are logged here for one year.')));
  };
  await load();
  return root;
}
