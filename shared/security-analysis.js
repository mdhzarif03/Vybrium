// Vault-wide password intelligence. Runs entirely on the client over decrypted items.
import { estimateStrength } from './strength.js';
import { parseUrl, registrableDomain } from './urlmatch.js';

const DAY = 86_400_000;

function domainOf(login) {
  const urls = Array.isArray(login.urls) ? login.urls : login.url ? [login.url] : [];
  for (const u of urls) {
    const p = parseUrl(u);
    if (p) return registrableDomain(p.hostname);
  }
  return '';
}

/**
 * logins: decrypted login payloads (each with id). breached: Map(id -> pwnedCount) from an opt-in check.
 * Returns per-item status, groups and prioritised recommendations.
 */
export function analyzeVault(logins, { now = Date.now(), breached = new Map(), defaultReminderDays = 180 } = {}) {
  const withPw = logins.filter((l) => l.password);
  const status = new Map();
  const ensure = (id) => {
    if (!status.has(id)) status.set(id, { id, issues: [], strength: null });
    return status.get(id);
  };

  // weak
  const weak = [];
  for (const l of withPw) {
    const r = estimateStrength(l.password, [l.name, l.username, l.email, domainOf(l)]);
    const s = ensure(l.id);
    s.strength = r;
    if (r.score <= 1) {
      weak.push(l.id);
      s.issues.push('weak');
    }
  }

  // reused: same password on items belonging to different sites
  const byPw = new Map();
  for (const l of withPw) {
    if (!byPw.has(l.password)) byPw.set(l.password, []);
    byPw.get(l.password).push(l);
  }
  const reusedGroups = [];
  for (const group of byPw.values()) {
    if (group.length < 2) continue;
    const domains = new Set(group.map((g) => domainOf(g) || g.id));
    if (domains.size >= 2) {
      reusedGroups.push(group.map((g) => g.id));
      for (const g of group) ensure(g.id).issues.push('reused');
    }
  }

  // duplicate entries: same site + same username saved more than once
  const byKey = new Map();
  for (const l of logins) {
    const d = domainOf(l);
    const u = (l.username || l.email || '').toLowerCase();
    if (!d || !u) continue;
    const k = d + '|' + u;
    if (!byKey.has(k)) byKey.set(k, []);
    byKey.get(k).push(l.id);
  }
  const duplicateGroups = [...byKey.values()].filter((g) => g.length > 1);
  for (const g of duplicateGroups) for (const id of g) ensure(id).issues.push('duplicate');

  // age / update reminders
  const old = [];
  for (const l of withPw) {
    const days = l.passwordReminderDays ?? defaultReminderDays;
    if (!days) continue;
    const changed = Date.parse(l.passwordUpdatedAt || l.updatedAt || l.createdAt || '') || now;
    if (now - changed > days * DAY) {
      old.push(l.id);
      ensure(l.id).issues.push('old');
    }
  }

  // insecure transport
  const insecure = logins.filter((l) => (l.urls || []).some((u) => /^http:\/\//i.test(u)) && !(l.urls || []).some((u) => /^https:\/\//i.test(u)));
  for (const l of insecure) ensure(l.id).issues.push('insecure-url');

  // breached (opt-in)
  const breachedIds = [];
  for (const [id, count] of breached) {
    if (count > 0) {
      breachedIds.push(id);
      ensure(id).issues.push('breached');
    }
  }

  const missingPassword = logins.filter((l) => !l.password).map((l) => l.id);
  const total = withPw.length;
  const bad = new Set([...weak, ...reusedGroups.flat(), ...breachedIds]);

  // Score: 100 minus weighted share of problem passwords
  let score = 100;
  if (total) {
    score -= Math.round((weak.length / total) * 35);
    score -= Math.round((new Set(reusedGroups.flat()).size / total) * 30);
    score -= Math.round((breachedIds.length / total) * 40);
    score -= Math.round((old.length / total) * 10);
    score -= Math.round((duplicateGroups.flat().length / total) * 5);
  }
  score = Math.max(0, Math.min(100, score));

  const recs = [];
  const rec = (id, severity, title, detail, items) => items.length && recs.push({ id, severity, title, detail, items });
  rec('breached', 'critical', 'Passwords found in known data breaches', 'Change these passwords now and anywhere else you used them.', breachedIds);
  rec('reused', 'high', 'Reused passwords', 'If one site is breached, attackers try the same password everywhere. Use a unique password per account.', [...new Set(reusedGroups.flat())]);
  rec('weak', 'high', 'Weak passwords', 'These passwords can be guessed quickly. Replace them with generated ones.', weak);
  rec('old', 'medium', 'Passwords due for an update', 'These have not changed within their reminder window.', old);
  rec('insecure-url', 'medium', 'Saved for an unencrypted (http) site', 'Passwords sent over http can be intercepted.', insecure.map((l) => l.id));
  rec('duplicate', 'low', 'Duplicate entries', 'The same account is stored more than once. Merge or delete the extras.', duplicateGroups.flat());
  rec('missing', 'low', 'Entries without a password', 'These logins have no password saved (passkey-only or incomplete).', missingPassword);
  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  recs.sort((a, b) => order[a.severity] - order[b.severity] || b.items.length - a.items.length);

  return {
    score,
    grade: score >= 90 ? 'Excellent' : score >= 75 ? 'Good' : score >= 55 ? 'Fair' : 'At risk',
    totals: {
      logins: logins.length,
      withPassword: total,
      weak: weak.length,
      reused: new Set(reusedGroups.flat()).size,
      duplicates: duplicateGroups.flat().length,
      old: old.length,
      insecure: insecure.length,
      breached: breachedIds.length,
      healthy: Math.max(0, total - bad.size),
    },
    weak, reusedGroups, duplicateGroups, old, breached: breachedIds,
    status,
    recommendations: recs,
  };
}
