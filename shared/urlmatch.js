// URL normalisation and credential matching for autofill and the identity map.
// Matching is deliberately conservative: a saved login only matches pages on the same
// registrable domain, and credentials saved for https are never offered on http pages.

// Small built-in list of multi-label public suffixes. Not a full Public Suffix List.
const MULTI = new Set(`co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk net.uk
com.au net.au org.au edu.au gov.au co.nz org.nz net.nz ac.nz
co.in net.in org.in ac.in gov.in firm.in gen.in ind.in
com.bd net.bd org.bd edu.bd gov.bd ac.bd info.bd
co.jp ne.jp or.jp ac.jp go.jp com.cn net.cn org.cn gov.cn edu.cn
com.br net.br org.br gov.br edu.br com.mx org.mx gob.mx com.ar com.co com.pe com.tr com.sg com.my com.hk com.tw com.ph com.pk com.ng co.za org.za co.ke co.id web.id co.kr or.kr
com.sa com.eg com.vn com.ua co.il`.split(/\s+/));

export function parseUrl(input) {
  if (!input) return null;
  let s = String(input).trim();
  if (!s) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'https://' + s;
  try {
    const u = new URL(s);
    if (!/^https?:$/.test(u.protocol)) return null;
    return u;
  } catch {
    return null;
  }
}
const isIp = (h) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(':');

export function registrableDomain(hostname) {
  const h = String(hostname).toLowerCase().replace(/\.$/, '');
  if (isIp(h) || !h.includes('.')) return h;
  const parts = h.split('.');
  const last2 = parts.slice(-2).join('.');
  if (MULTI.has(last2) && parts.length >= 3) return parts.slice(-3).join('.');
  return last2;
}

const isLocal = (h) => h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h.endsWith('.localhost');

/**
 * Returns 'exact' (same host), 'domain' (same registrable domain, different subdomain) or null.
 * Saved https logins do not match http pages (downgrade protection) except for localhost.
 */
export function matchUrl(savedUrl, pageUrl) {
  const a = parseUrl(savedUrl);
  const b = parseUrl(pageUrl);
  if (!a || !b) return null;
  if (a.protocol === 'https:' && b.protocol === 'http:' && !isLocal(b.hostname)) return null;
  if (a.hostname === b.hostname) return 'exact';
  if (isIp(a.hostname) || isIp(b.hostname)) return null;
  return registrableDomain(a.hostname) === registrableDomain(b.hostname) ? 'domain' : null;
}

export function displayDomain(url) {
  const u = parseUrl(url);
  return u ? u.hostname.replace(/^www\./, '') : '';
}

/** Best credential matches for a page, exact host matches first. */
export function findMatches(logins, pageUrl) {
  const out = [];
  for (const l of logins) {
    const urls = Array.isArray(l.urls) ? l.urls : l.url ? [l.url] : [];
    let best = null;
    for (const u of urls) {
      const m = matchUrl(u, pageUrl);
      if (m === 'exact') { best = 'exact'; break; }
      if (m === 'domain') best = 'domain';
    }
    if (best) out.push({ login: l, match: best });
  }
  return out.sort((x, y) => (x.match === y.match ? 0 : x.match === 'exact' ? -1 : 1) || (y.login.favorite ? 1 : 0) - (x.login.favorite ? 1 : 0));
}
