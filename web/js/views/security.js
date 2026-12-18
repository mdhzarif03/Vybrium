import { h, s, icon, pill, toast, emptyState, ago, field, modal, fill } from '../ui.js';
import { analyzeVault } from '/shared/security-analysis.js';
import { sha1HexUpper } from '/shared/crypto.js';
import { displayDomain } from '/shared/urlmatch.js';

export function scoreRing(score) {
  const R = 52;
  const C = 2 * Math.PI * R;
  const color = score >= 90 ? 'var(--ok)' : score >= 75 ? 'var(--ok)' : score >= 55 ? 'var(--warn)' : 'var(--danger)';
  return s('svg', { class: 'score-ring', viewBox: '0 0 130 130', role: 'img', 'aria-label': `Security score ${score} out of 100` },
    s('circle', { class: 'bg', cx: 65, cy: 65, r: R }),
    s('circle', { class: 'fg', cx: 65, cy: 65, r: R, stroke: color, 'stroke-dasharray': C, 'stroke-dashoffset': C * (1 - score / 100) }),
    s('text', { x: 65, y: 62, 'font-size': 30, 'font-weight': 700 }, String(score)),
    s('text', { x: 65, y: 84, 'font-size': 11, fill: 'var(--muted)' }, 'out of 100'));
}

/** Pwned Passwords range API (k-anonymity): only the first 5 hex chars of the SHA-1 are sent. */
export async function pwnedCount(password, cache = new Map()) {
  const full = await sha1HexUpper(password);
  const prefix = full.slice(0, 5);
  if (!cache.has(prefix)) {
    const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { 'Add-Padding': 'true' }, referrerPolicy: 'no-referrer', credentials: 'omit' });
    if (!res.ok) throw new Error(`Pwned Passwords returned ${res.status}`);
    cache.set(prefix, await res.text());
  }
  for (const line of cache.get(prefix).split('\n')) {
    const [suffix, n] = line.trim().split(':');
    if (suffix === full.slice(5)) return Number(n);
  }
  return 0;
}

const SEV = { critical: 'danger', high: 'warn', medium: 'accent', low: '' };

export default async function (app) {
  const v = app.vault;
  const root = h('div');
  const state = { breached: new Map(), checking: false, progress: '', lastCheck: null, serverStatus: null, emailResults: null, alerts: [] };
  try { state.serverStatus = await app.api.securityStatus(); } catch { /* offline */ }
  try { state.alerts = (await app.api.alerts()).alerts.filter((a) => a.type === 'breach' || a.type === 'account_locked'); } catch { /* offline */ }

  async function runPasswordCheck() {
    if (state.checking) return;
    state.checking = true;
    const logins = v.logins().filter((l) => l.password);
    const cache = new Map();
    const result = new Map();
    try {
      let i = 0;
      for (const l of logins) {
        state.progress = `Checking ${++i} of ${logins.length}...`;
        draw();
        const n = await pwnedCount(l.password, cache);
        if (n > 0) result.set(l.id, n);
      }
      state.breached = result;
      state.lastCheck = Date.now();
      toast(result.size ? `${result.size} password${result.size > 1 ? 's' : ''} found in known breaches` : 'None of your passwords were found in known breaches', result.size ? 'error' : 'success', 6000);
    } catch (e) { toast(`Check failed: ${e.message}. Are you online?`, 'error', 6000); }
    state.checking = false;
    state.progress = '';
    draw();
  }

  async function runEmailCheck() {
    const emails = [...new Set([app.session.email, ...v.logins().flatMap((l) => [l.email, /@/.test(l.username || '') ? l.username : null]).filter(Boolean)].map((e) => e.toLowerCase()))].slice(0, 10);
    try {
      const r = await app.api.breachCheck(emails);
      state.emailResults = r.results;
      state.alerts = (await app.api.alerts()).alerts.filter((a) => a.type === 'breach' || a.type === 'account_locked');
      draw();
    } catch (e) { toast(e.message, 'error', 7000); }
  }

  function draw() {
    const a = analyzeVault(v.logins(), { defaultReminderDays: v.settings().defaultReminderDays, breached: state.breached });
    const t = a.totals;
    const nameOf = (id) => v.get(id)?.name || 'Unknown';
    const tile = (n, label, bad) => h('div', { class: 'card stat' }, h('div', { class: 'num', style: bad && n ? { color: 'var(--danger)' } : {} }, n), h('div', { class: 'lab' }, label));
    fill(root, 
      h('div', { class: 'page-head' }, h('h1', {}, 'Security intelligence')),
      h('div', { class: 'grid', style: { gridTemplateColumns: 'auto 1fr', alignItems: 'stretch', marginBottom: '1rem' } },
        h('div', { class: 'card', style: { display: 'grid', placeItems: 'center' } }, scoreRing(a.score), h('strong', {}, a.grade)),
        h('div', { class: 'grid cols-4' }, tile(t.logins, 'Saved logins'), tile(t.weak, 'Weak passwords', true), tile(t.reused, 'Reused passwords', true), tile(t.breached, state.lastCheck ? 'Breached passwords' : 'Breached (not checked)', true), tile(t.old, 'Due for update'), tile(t.duplicates, 'Duplicate entries'), tile(t.insecure, 'Saved for http sites'), tile(t.healthy, 'Healthy passwords'))),
      h('div', { class: 'card' },
        h('div', { class: 'row between' }, h('h2', {}, 'Breach monitoring'), state.lastCheck && h('span', { class: 'muted small' }, `Passwords last checked ${ago(state.lastCheck)}`)),
        h('div', { class: 'grid cols-2' },
          h('div', {}, h('h3', {}, 'Password exposure'), h('p', { class: 'muted small' }, 'Compares your passwords against the Have I Been Pwned database. Only the first 5 characters of each password\'s SHA-1 hash leave your device (k-anonymity); the password and your identity never do.'),
            h('button', { class: 'primary', disabled: state.checking || !t.withPassword, onclick: runPasswordCheck }, icon('shield'), state.checking ? state.progress : 'Check my passwords')),
          h('div', {}, h('h3', {}, 'Email exposure'),
            state.serverStatus?.breachMonitoringAvailable
              ? [h('p', { class: 'muted small' }, 'Checks your account email and up to nine email addresses saved in your vault. The addresses (not passwords) are sent to this server, which asks Have I Been Pwned.'),
                h('div', { class: 'row' }, h('button', { class: 'primary', onclick: runEmailCheck }, icon('bell'), 'Check email addresses'), h('span', { class: 'muted small' }, 'Turn on automatic monitoring in Settings.'))]
              : h('div', { class: 'notice' }, 'Email breach monitoring needs a Have I Been Pwned API key on the server (HIBP_API_KEY). See docs/self-hosting.md. Password checks above work without it.')),
        ),
        state.emailResults && h('div', { style: { marginTop: '1rem' } }, h('h3', {}, 'Email results'), h('div', { class: 'table-wrap' }, h('table', { class: 'table' }, h('tbody', {}, state.emailResults.map((r) => h('tr', {}, h('td', {}, r.email), h('td', {}, r.breaches.length ? [pill(`${r.breaches.length} breach${r.breaches.length > 1 ? 'es' : ''}`, 'danger'), ' ', r.breaches.join(', ')] : pill('No breaches found', 'ok')))))))),
        state.alerts.length > 0 && h('div', { style: { marginTop: '1rem' } }, h('h3', {}, 'Security notifications'), h('ul', { class: 'list' }, state.alerts.slice(0, 6).map((al) => h('li', { style: { cursor: 'default' } }, icon('warn', 16), h('div', { class: 'grow' }, h('div', { class: 'name', style: { whiteSpace: 'normal' } }, al.title), h('div', { class: 'sub', style: { whiteSpace: 'normal' } }, al.body)), h('span', { class: 'muted small' }, ago(al.ts))))))),
      h('div', { class: 'card' }, h('h2', {}, 'Recommendations'),
        a.recommendations.length ? a.recommendations.map((r) => h('div', { class: `rec ${r.severity}`, style: { margin: '1rem 0' } },
          h('div', { class: 'row' }, h('strong', {}, r.title), pill(r.severity, SEV[r.severity]), h('span', { class: 'muted small' }, `${r.items.length} item${r.items.length > 1 ? 's' : ''}`)),
          h('p', { class: 'muted small', style: { margin: '.2rem 0 .5rem' } }, r.detail),
          h('div', { class: 'tags' }, r.items.slice(0, 30).map((id) => h('a', { class: 'pill accent', href: `#/vault?id=${encodeURIComponent(id)}`, style: { textDecoration: 'none' } }, `${nameOf(id)}${state.breached.get(id) ? ` (${state.breached.get(id).toLocaleString()}×)` : ''}`)), r.items.length > 30 && pill(`+${r.items.length - 30} more`))))
          : emptyState(t.logins ? 'Nothing to fix' : 'No logins yet', t.logins ? 'Your passwords look healthy. Run the breach check for a deeper look.' : 'Add logins to your vault to see a security analysis.')),
      reusedDetail(a, nameOf));
  }
  const reusedDetail = (a, nameOf) => a.reusedGroups.length > 0 && h('div', { class: 'card' }, h('h2', {}, 'Reused password groups'),
    a.reusedGroups.map((g) => h('p', {}, g.map((id) => h('a', { href: `#/vault?id=${encodeURIComponent(id)}` }, nameOf(id))).flatMap((x, i) => (i ? [', ', x] : [x])), h('span', { class: 'muted small' }, `  share one password`))));
  draw();
  const unsub = app.on((ev) => { if (ev === 'vault:synced' && !state.checking) draw(); });
  return { el: root, cleanup: unsub };
}
