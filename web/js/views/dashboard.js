import { h, icon, pill, ago, copyText, emptyState, fill } from '../ui.js';
import { analyzeVault } from '/shared/security-analysis.js';
import { buildIdentityGraph } from '/shared/identity-graph.js';
import { scoreRing } from './security.js';
import { avatar } from './vault.js';
import { describeEvent } from './activity.js';

export default async function (app) {
  const v = app.vault;
  const root = h('div');
  let account = null; let devices = []; let events = []; let alerts = [];
  const load = async () => {
    const r = await Promise.allSettled([app.api.account(), app.api.devices(), app.api.activity(6), app.api.alerts()]);
    if (r[0].status === 'fulfilled') account = r[0].value;
    if (r[1].status === 'fulfilled') devices = r[1].value.devices;
    if (r[2].status === 'fulfilled') events = r[2].value.events;
    if (r[3].status === 'fulfilled') alerts = r[3].value.alerts.filter((a) => !a.read);
  };
  await load();

  function draw() {
    const logins = v.logins();
    const a = analyzeVault(logins, { defaultReminderDays: v.settings().defaultReminderDays });
    const g = buildIdentityGraph(logins, { weakIds: new Set(a.weak), reusedIds: new Set(a.reusedGroups.flat()), totpLoginIds: new Set(logins.filter((l) => l.totpId).map((l) => l.id)) });
    const st = v.status;
    const favs = [...logins.filter((l) => l.favorite), ...logins.filter((l) => !l.favorite)].slice(0, 6);
    const stat = (href, num, label, ic) => h('a', { class: 'card stat', href, style: { textDecoration: 'none', color: 'inherit' } }, h('div', { class: 'row' }, icon(ic, 16), h('span', { class: 'lab' }, label)), h('div', { class: 'num' }, num));
    fill(root, 
      h('div', { class: 'page-head' }, h('h1', {}, `Welcome${app.session.user.displayName ? ', ' + app.session.user.displayName : ''}`), h('span', { class: 'muted' }, 'Your digital identity. Fortified.')),
      alerts.length > 0 && h('div', { class: 'notice warn', role: 'alert' }, h('strong', {}, `${alerts.length} unread security alert${alerts.length > 1 ? 's' : ''}: `), alerts[0].title, ' ', h('a', { href: '#/activity' }, 'View alerts')),
      v.undecryptable.size > 0 && h('div', { class: 'notice danger' }, `${v.undecryptable.size} item${v.undecryptable.size > 1 ? 's' : ''} could not be decrypted with your current key. This can happen after a vault reset on the server.`),
      h('div', { class: 'grid cols-4' }, stat('#/vault', logins.length, 'Passwords', 'key'), stat('#/authenticator', v.totps().length, 'Authenticator codes', 'clock'), stat('#/devices', devices.length || '-', 'Connected devices', 'device'), stat('#/identity', g.stats.spof.length, 'Single points of failure', 'map')),
      h('div', { class: 'grid cols-2', style: { marginTop: '1rem' } },
        h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h2', {}, 'Security health'), h('a', { href: '#/security' }, 'Details')),
          h('div', { class: 'row', style: { gap: '1.5rem' } }, scoreRing(a.score), h('div', {}, h('strong', {}, a.grade), a.recommendations.length ? h('ul', { style: { paddingLeft: '1.1rem', margin: '.4rem 0' } }, a.recommendations.slice(0, 3).map((r) => h('li', {}, `${r.items.length} ${r.title.toLowerCase()}`))) : h('p', { class: 'muted' }, logins.length ? 'No issues found.' : 'Add logins to see your score.')))),
        h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h2', {}, 'Sync'), h('a', { href: '#/sync' }, 'Manage')),
          h('dl', { class: 'kv' },
            h('dt', {}, 'Status'), h('dd', {}, st.syncing ? pill('Syncing', 'accent') : st.error ? pill(st.offline ? 'Offline' : 'Error', 'danger') : pill('Up to date', 'ok')),
            h('dt', {}, 'Last synced'), h('dd', {}, st.lastSyncAt ? ago(st.lastSyncAt) : 'never'),
            h('dt', {}, 'Waiting to upload'), h('dd', {}, String(v.pendingCount())),
            v.conflicts().length > 0 && [h('dt', {}, 'Conflicts'), h('dd', {}, pill(String(v.conflicts().length), 'warn'), h('a', { href: '#/sync' }, 'Resolve'))],
            h('dt', {}, 'Encryption'), h('dd', {}, 'End-to-end (AES-256-GCM)')),
          h('button', { style: { marginTop: '.8rem' }, disabled: st.syncing, onclick: () => v.sync().then(load).catch((e) => app.toast(e.offline ? 'Offline: changes will sync when you are back online' : e.message, 'error')) }, icon('sync'), 'Sync now'))),
      h('div', { class: 'grid cols-2', style: { marginTop: '1rem' } },
        h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h2', {}, 'Quick access'), h('a', { href: '#/vault' }, 'Open vault')),
          favs.length ? h('ul', { class: 'list' }, favs.map((l) => h('li', { onclick: () => app.nav(`/vault?id=${l.id}`) }, avatar(l.name), h('div', { class: 'grow' }, h('div', { class: 'name' }, l.favorite && '★ ', l.name), h('div', { class: 'sub' }, l.username || l.email || '')),
            l.username && h('button', { class: 'icon-btn', 'aria-label': 'Copy username', title: 'Copy username', onclick: (e) => { e.stopPropagation(); copyText(l.username, { label: 'Username copied', clearAfterSec: 0 }); } }, icon('copy', 16)),
            l.password && h('button', { class: 'icon-btn', 'aria-label': 'Copy password', title: 'Copy password', onclick: (e) => { e.stopPropagation(); copyText(l.password, { label: 'Password copied', clearAfterSec: v.settings().clipboardClearSeconds }); } }, icon('key', 16)))))
            : emptyState('No logins yet', 'Your favorites appear here.', h('a', { class: 'btn primary', href: '#/vault' }, 'Add a login'))),
        h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h2', {}, 'Recent security activity'), h('a', { href: '#/activity' }, 'All activity')),
          events.length ? h('ul', { class: 'list' }, events.map((e) => h('li', { style: { cursor: 'default' } }, h('div', { class: 'grow' }, h('div', { class: 'name', style: { whiteSpace: 'normal' } }, describeEvent(e)), h('div', { class: 'sub' }, `${ago(e.ts)}${e.ip ? ' · ' + e.ip : ''}`)))))
            : h('p', { class: 'muted' }, 'No activity to show (or you are offline).'))),
      h('div', { class: 'card', style: { marginTop: '1rem' } }, h('div', { class: 'row between' }, h('h2', {}, 'Digital identity'), h('a', { href: '#/identity' }, 'Open map')),
        h('p', { class: 'muted', style: { margin: 0 } }, g.stats.accounts ? `${g.stats.accounts} accounts linked through ${g.stats.emails} email address${g.stats.emails === 1 ? '' : 'es'} and ${g.stats.phones} recovery phone${g.stats.phones === 1 ? '' : 's'}.${g.stats.spof.length ? ` ${g.stats.spof.length} single point${g.stats.spof.length > 1 ? 's' : ''} of failure found.` : ''}` : 'Your account relationships will appear here once you add logins.')));
  }
  draw();
  const unsub = app.on((ev) => { if (ev === 'vault:synced' || ev === 'vault:change' || ev === 'vault:status') draw(); });
  return { el: root, cleanup: unsub };
}
