// Digital Identity Map: builds a dependency graph from the user's own (decrypted) vault data.
//
// Nodes:   account:<loginId>  - a saved login
//          email:<address>    - an email address referenced by logins (as login id or recovery address)
//          phone:<number>     - a recovery phone number
// Edges:   account --login_email--> email      (the address used to sign in)
//          account --recovery_email--> email   (the address that can reset it)
//          account --recovery_phone--> phone
//          account --recovery_account--> account (explicitly chosen recovery account)
//          email --mailbox--> account          (the email address is itself a saved account, e.g. a Gmail login)
//
// "Dependents" of a node = accounts that would be affected (locked out or taken over) if that node were lost
// or compromised, following the edges transitively. A single point of failure (SPOF) is a node many accounts
// depend on. The thresholds are heuristics and are exposed as options.
import { parseUrl, registrableDomain } from './urlmatch.js';

const MAILBOX_DOMAINS = new Set(['google.com', 'gmail.com', 'outlook.com', 'live.com', 'microsoft.com', 'hotmail.com', 'yahoo.com', 'proton.me', 'protonmail.com', 'icloud.com', 'apple.com', 'zoho.com', 'fastmail.com', 'aol.com', 'gmx.com', 'mail.com', 'tutanota.com', 'tuta.com']);
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const norm = (e) => String(e || '').trim().toLowerCase();

function domainOf(l) {
  for (const u of l.urls || (l.url ? [l.url] : [])) {
    const p = parseUrl(u);
    if (p) return registrableDomain(p.hostname);
  }
  return '';
}
function accountEmails(l) {
  const set = new Set();
  if (EMAIL_RE.test(norm(l.email))) set.add(norm(l.email));
  if (EMAIL_RE.test(norm(l.username))) set.add(norm(l.username));
  return set;
}

export function buildIdentityGraph(logins, { spofThreshold = 3, weakIds = new Set(), reusedIds = new Set(), totpLoginIds = new Set() } = {}) {
  const nodes = new Map();
  const edges = [];
  const addNode = (n) => { if (!nodes.has(n.id)) nodes.set(n.id, { dependents: 0, ...n }); return nodes.get(n.id); };
  const addEdge = (from, to, type) => { if (from !== to && !edges.some((e) => e.from === from && e.to === to && e.type === type)) edges.push({ from, to, type }); };

  const byId = new Map(logins.map((l) => [l.id, l]));
  for (const l of logins) {
    addNode({ id: 'account:' + l.id, type: 'account', label: l.name || domainOf(l) || 'Untitled', domain: domainOf(l), refId: l.id, category: l.category || '', userCritical: !!l.critical, weak: weakIds.has(l.id), reused: reusedIds.has(l.id), hasTotp: totpLoginIds.has(l.id) });
  }

  // Which account "is" each email address? (A saved login on a mailbox provider whose own address matches.)
  const mailboxOwner = new Map();
  for (const l of logins) {
    const mailbox = MAILBOX_DOMAINS.has(domainOf(l)) || l.category === 'email';
    if (!mailbox) continue;
    for (const e of accountEmails(l)) if (!mailboxOwner.has(e)) mailboxOwner.set(e, l.id);
  }

  const emailNode = (addr) => {
    const n = addNode({ id: 'email:' + addr, type: 'email', label: addr });
    const owner = mailboxOwner.get(addr);
    if (owner) { n.mailboxAccount = owner; addEdge(n.id, 'account:' + owner, 'mailbox'); }
    return n;
  };

  for (const l of logins) {
    const a = 'account:' + l.id;
    // A mailbox account that signs in with its own address does not depend on itself.
    for (const e of accountEmails(l)) { emailNode(e); if (mailboxOwner.get(e) !== l.id) addEdge(a, 'email:' + e, 'login_email'); }
    for (const r of l.recoveryEmails || (l.recoveryEmail ? [l.recoveryEmail] : [])) {
      const e = norm(r);
      if (EMAIL_RE.test(e)) { emailNode(e); addEdge(a, 'email:' + e, 'recovery_email'); }
    }
    if (l.recoveryPhone) {
      const p = String(l.recoveryPhone).replace(/[^\d+]/g, '');
      if (p) { addNode({ id: 'phone:' + p, type: 'phone', label: l.recoveryPhone }); addEdge(a, 'phone:' + p, 'recovery_phone'); }
    }
    for (const rid of l.recoveryAccountIds || []) if (byId.has(rid)) addEdge(a, 'account:' + rid, 'recovery_account');
  }

  // Resolve an edge target to the account(s) that ultimately control it
  const out = new Map();
  for (const e of edges) { if (!out.has(e.from)) out.set(e.from, []); out.get(e.from).push(e.to); }
  const reverse = new Map();
  for (const e of edges) { if (!reverse.has(e.to)) reverse.set(e.to, []); reverse.get(e.to).push(e.from); }

  // dependents(x): all account nodes that reach x by following edges (transitive, via reverse adjacency)
  const dependentsOf = (id) => {
    const seen = new Set();
    const stack = [...(reverse.get(id) || [])];
    while (stack.length) {
      const cur = stack.pop();
      if (seen.has(cur) || cur === id) continue;
      seen.add(cur);
      for (const p of reverse.get(cur) || []) stack.push(p);
    }
    return [...seen].filter((s) => s.startsWith('account:'));
  };
  for (const n of nodes.values()) {
    const deps = dependentsOf(n.id);
    n.dependents = deps.length;
    n.dependentIds = deps;
    // an email node's dependents also flow into its mailbox account
    n.degreeIn = (reverse.get(n.id) || []).length;
  }
  // Mailbox accounts inherit dependents from their email address
  for (const n of nodes.values()) {
    if (n.type === 'email' && n.mailboxAccount) {
      const acct = nodes.get('account:' + n.mailboxAccount);
      const merged = new Set([...(acct.dependentIds || []), ...n.dependentIds]);
      merged.delete(acct.id);
      acct.dependentIds = [...merged];
      acct.dependents = merged.size;
    }
  }

  // Cycles of recovery (A recovers B and B recovers A)
  const cycles = [];
  const seenPair = new Set();
  for (const [from, tos] of out) {
    if (!from.startsWith('account:')) continue;
    for (const to of tos) {
      const back = (out.get(to) || []);
      const key = [from, to].sort().join('|');
      if (to.startsWith('account:') && back.includes(from) && !seenPair.has(key)) { seenPair.add(key); cycles.push([from, to]); }
    }
  }

  const risky = (n) => n.type === 'account' && (n.weak || n.reused || !n.hasTotp);
  const critical = [];
  const spof = [];
  for (const n of nodes.values()) {
    if (n.type === 'phone') n.critical = n.dependents >= spofThreshold;
    const isCritical = n.userCritical || n.dependents >= spofThreshold;
    n.critical = isCritical;
    n.spof = n.dependents >= spofThreshold;
    n.risk = n.spof ? (n.type === 'account' && (n.weak || n.reused) ? 'high' : risky(n) ? 'medium' : 'elevated') : isCritical ? 'elevated' : 'normal';
    if (isCritical) critical.push(n.id);
    if (n.spof) spof.push(n.id);
  }

  const list = [...nodes.values()];
  return {
    nodes: list,
    edges,
    stats: {
      accounts: list.filter((n) => n.type === 'account').length,
      emails: list.filter((n) => n.type === 'email').length,
      phones: list.filter((n) => n.type === 'phone').length,
      critical: critical.sort((a, b) => nodes.get(b).dependents - nodes.get(a).dependents),
      spof: spof.sort((a, b) => nodes.get(b).dependents - nodes.get(a).dependents),
      cycles,
      isolated: list.filter((n) => n.type === 'account' && !edges.some((e) => e.from === n.id || e.to === n.id)).map((n) => n.id),
    },
  };
}

export const EDGE_LABELS = { login_email: 'signs in with', recovery_email: 'recovers via', recovery_phone: 'recovers via phone', recovery_account: 'recovers via account', mailbox: 'is the mailbox of' };
