import { h, s, icon, pill, emptyState, fill } from '../ui.js';
import { analyzeVault } from '/shared/security-analysis.js';
import { buildIdentityGraph, EDGE_LABELS } from '/shared/identity-graph.js';

const TYPE_COLOR = { account: 'var(--accent)', email: '#e08a00', phone: '#8e44ad' };
const RISK_STROKE = { high: 'var(--danger)', medium: 'var(--warn)', elevated: 'var(--warn)', normal: 'var(--surface)' };

/** Deterministic Fruchterman-Reingold layout (no dependencies). Positions are clamped inside the frame. */
function layout(nodes, edges, W = 900, H = 600) {
  const n = nodes.length;
  const pad = 50;
  const idx = new Map(nodes.map((nd, i) => [nd.id, i]));
  let seed = 42;
  const rnd = () => ((seed = (seed * 1664525 + 1013904223) >>> 0) / 2 ** 32);
  const pos = nodes.map((_, i) => ({ x: W / 2 + Math.cos((i / n) * 6.2832) * W * 0.25 + (rnd() - 0.5) * 10, y: H / 2 + Math.sin((i / n) * 6.2832) * H * 0.25 + (rnd() - 0.5) * 10, dx: 0, dy: 0 }));
  const links = edges.map((e) => [idx.get(e.from), idx.get(e.to)]).filter(([a, b]) => a !== undefined && b !== undefined);
  const k = Math.sqrt(((W - 2 * pad) * (H - 2 * pad)) / Math.max(n, 1)) * 0.5;
  const iters = n > 200 ? 100 : 250;
  let temp = W / 8;
  for (let it = 0; it < iters; it++) {
    for (const p of pos) { p.dx = 0; p.dy = 0; }
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        let dx = pos[i].x - pos[j].x; let dy = pos[i].y - pos[j].y;
        let d = Math.hypot(dx, dy);
        if (d < 0.01) { dx = rnd() - 0.5; dy = rnd() - 0.5; d = Math.hypot(dx, dy) || 1; }
        const f = d > 3 * k ? 0 : (k * k) / d; // repulsion magnitude (short-range, so unlinked nodes are not flung to the edges)
        pos[i].dx += (dx / d) * f; pos[i].dy += (dy / d) * f; pos[j].dx -= (dx / d) * f; pos[j].dy -= (dy / d) * f;
      }
    }
    for (const [a, b] of links) {
      const dx = pos[a].x - pos[b].x; const dy = pos[a].y - pos[b].y;
      const d = Math.hypot(dx, dy) || 1;
      const f = (d * d) / k; // attraction magnitude
      pos[a].dx -= (dx / d) * f; pos[a].dy -= (dy / d) * f; pos[b].dx += (dx / d) * f; pos[b].dy += (dy / d) * f;
    }
    for (const p of pos) {
      p.dx += (W / 2 - p.x) * 0.12; p.dy += (H / 2 - p.y) * 0.12; // gentle gravity keeps components together
      const d = Math.hypot(p.dx, p.dy) || 1;
      const step = Math.min(d, temp);
      p.x = Math.min(W - pad, Math.max(pad, p.x + (p.dx / d) * step));
      p.y = Math.min(H - pad, Math.max(pad, p.y + (p.dy / d) * step));
    }
    temp = Math.max(0.5, temp * 0.97);
  }
  return pos;
}

export default function (app) {
  const v = app.vault;
  const logins = v.logins();
  if (!logins.length) return h('div', {}, h('div', { class: 'page-head' }, h('h1', {}, 'Digital identity map')), emptyState('No accounts to map yet', 'Add logins (with their email addresses and recovery details) and Vybrium will draw how your accounts depend on each other.', h('a', { class: 'btn primary', href: '#/vault' }, 'Go to vault')));

  const a = analyzeVault(logins, { defaultReminderDays: v.settings().defaultReminderDays });
  const weakIds = new Set(a.weak);
  const reusedIds = new Set(a.reusedGroups.flat());
  const totpIds = new Set(logins.filter((l) => l.totpId && v.get(l.totpId)).map((l) => l.id));
  const g = buildIdentityGraph(logins, { weakIds, reusedIds, totpLoginIds: totpIds });
  const byId = new Map(g.nodes.map((n) => [n.id, n]));
  const W = 900; const H = 600;
  const pos = layout(g.nodes, g.edges, W, H);
  const P = new Map(g.nodes.map((n, i) => [n.id, pos[i]]));

  const view = { x: 0, y: 0, w: W, h: H };
  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Digital identity map. Accounts, email addresses and recovery methods with the relationships between them.' });
  const edgeLayer = s('g'); const nodeLayer = s('g');
  svg.append(s('defs', {}, s('marker', { id: 'arrow', viewBox: '0 0 10 10', refX: 18, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto-start-reverse' }, s('path', { d: 'M0 0L10 5L0 10z', fill: 'var(--muted)', 'fill-opacity': 0.6 }))), edgeLayer, nodeLayer);
  const edgeEls = g.edges.map((e) => { const p1 = P.get(e.from); const p2 = P.get(e.to); const el = s('line', { class: 'edge', x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y, 'marker-end': 'url(#arrow)' }); edgeLayer.append(el); return [e, el]; });
  const detail = h('div', { class: 'card' });
  let selected = null;
  const radius = (n) => (n.type === 'account' ? 9 : 8) + Math.min(14, n.dependents * 2);
  const nodeEls = new Map();
  for (const n of g.nodes) {
    const p = P.get(n.id);
    const label = n.label.length > 22 ? n.label.slice(0, 21) + '…' : n.label;
    const el = s('g', { class: 'node', transform: `translate(${p.x} ${p.y})`, tabindex: 0, role: 'button', 'aria-label': `${n.type} ${n.label}, ${n.dependents} dependent accounts${n.spof ? ', single point of failure' : ''}` },
      s('circle', { r: radius(n), fill: TYPE_COLOR[n.type], stroke: RISK_STROKE[n.risk] || 'var(--surface)', 'stroke-width': n.risk === 'high' ? 4 : n.spof || n.critical ? 3 : 1.5 }),
      s('text', { y: radius(n) + 12, 'text-anchor': 'middle' }, label));
    el.addEventListener('click', (ev) => { ev.stopPropagation(); select(n.id); });
    el.addEventListener('keydown', (ev) => ev.key === 'Enter' && select(n.id));
    nodeLayer.append(el);
    nodeEls.set(n.id, el);
  }
  function select(id) {
    selected = id;
    const n = byId.get(id);
    nodeEls.forEach((el, k) => el.classList.toggle('sel', k === id));
    for (const [e, el] of edgeEls) el.classList.toggle('hl', id !== null && (e.from === id || e.to === id));
    if (!n) { fill(detail, h('p', { class: 'muted' }, 'Select a node to see what depends on it.')); return; }
    const outs = g.edges.filter((e) => e.from === id); const ins = g.edges.filter((e) => e.to === id);
    const list = (edges, dir) => edges.map((e) => { const o = byId.get(dir === 'out' ? e.to : e.from); return h('li', { style: { cursor: 'pointer' }, onclick: () => select(o.id) }, h('span', { class: 'muted small' }, dir === 'out' ? EDGE_LABELS[e.type] : `${EDGE_LABELS[e.type]} this`), ' ', h('strong', {}, o.label)); });
    fill(detail, 
      h('div', { class: 'row between' }, h('h2', { style: { margin: 0 } }, n.label), pill(n.type, 'accent')),
      h('div', { class: 'tags', style: { margin: '.5rem 0' } }, n.spof && pill('Single point of failure', 'danger'), n.critical && !n.spof && pill('Critical', 'warn'), n.weak && pill('Weak password', 'danger'), n.reused && pill('Reused password', 'danger'), n.type === 'account' && !n.hasTotp && pill('No 2FA linked', 'warn'), n.type === 'account' && n.hasTotp && pill('2FA linked', 'ok')),
      h('p', {}, n.dependents ? [h('strong', {}, String(n.dependents)), ` account${n.dependents > 1 ? 's' : ''} would be affected if this ${n.type === 'account' ? 'account were lost or taken over' : 'were lost or compromised'}:`] : 'No other accounts depend on this.'),
      n.dependents > 0 && h('ul', { class: 'list' }, n.dependentIds.slice(0, 15).map((d) => h('li', { onclick: () => select(d) }, h('span', { class: 'name' }, byId.get(d).label)))),
      outs.length > 0 && [h('h3', {}, 'Relies on'), h('ul', { class: 'list' }, list(outs, 'out'))],
      ins.length > 0 && [h('h3', {}, 'Depended on by'), h('ul', { class: 'list' }, list(ins, 'in'))],
      n.refId && h('a', { class: 'btn', href: `#/vault?id=${encodeURIComponent(n.refId)}` }, icon('key', 16), 'Open in vault'));
  }
  select(null);

  // pan & zoom
  let drag = null;
  const apply = () => svg.setAttribute('viewBox', `${view.x} ${view.y} ${view.w} ${view.h}`);
  svg.addEventListener('wheel', (ev) => { ev.preventDefault(); const r = svg.getBoundingClientRect(); const f = ev.deltaY < 0 ? 0.85 : 1.18; const mx = view.x + ((ev.clientX - r.left) / r.width) * view.w; const my = view.y + ((ev.clientY - r.top) / r.height) * view.h; view.w *= f; view.h *= f; view.x = mx - ((ev.clientX - r.left) / r.width) * view.w; view.y = my - ((ev.clientY - r.top) / r.height) * view.h; apply(); }, { passive: false });
  svg.addEventListener('pointerdown', (ev) => { drag = { x: ev.clientX, y: ev.clientY, vx: view.x, vy: view.y }; svg.classList.add('dragging'); svg.setPointerCapture(ev.pointerId); });
  svg.addEventListener('pointermove', (ev) => { if (!drag) return; const r = svg.getBoundingClientRect(); view.x = drag.vx - ((ev.clientX - drag.x) / r.width) * view.w; view.y = drag.vy - ((ev.clientY - drag.y) / r.height) * view.h; apply(); });
  svg.addEventListener('pointerup', () => { drag = null; svg.classList.remove('dragging'); });
  svg.addEventListener('click', () => select(null));
  const zoom = (f) => { const cx = view.x + view.w / 2; const cy = view.y + view.h / 2; view.w *= f; view.h *= f; view.x = cx - view.w / 2; view.y = cy - view.h / 2; apply(); };

  const st = g.stats;
  const nm = (id) => byId.get(id).label;
  const el = h('div', {},
    h('div', { class: 'page-head' }, h('h1', {}, 'Digital identity map'), h('div', { class: 'row' }, h('button', { onclick: () => zoom(0.8), 'aria-label': 'Zoom in' }, '+'), h('button', { onclick: () => zoom(1.25), 'aria-label': 'Zoom out' }, '−'), h('button', { onclick: () => { Object.assign(view, { x: 0, y: 0, w: W, h: H }); apply(); } }, 'Reset view'))),
    h('div', { class: 'strip' },
      h('div', { class: 'stat' }, h('div', { class: 'num' }, st.accounts), h('div', { class: 'lab' }, 'Accounts')),
      h('div', { class: 'stat' }, h('div', { class: 'num' }, st.emails + st.phones), h('div', { class: 'lab' }, 'Emails & phones')),
      h('div', { class: 'stat' }, h('div', { class: 'num', style: st.spof.length ? { color: 'var(--danger)' } : {} }, st.spof.length), h('div', { class: 'lab' }, 'Single points of failure')),
      h('div', { class: 'stat' }, h('div', { class: 'num' }, st.cycles.length), h('div', { class: 'lab' }, 'Circular recovery links'))),
    h('div', { class: 'grid', style: { gridTemplateColumns: 'minmax(0,2fr) minmax(260px,1fr)' } },
      h('div', {}, h('div', { class: 'map-wrap' }, svg), h('div', { class: 'legend', style: { marginTop: '.6rem' } }, h('span', {}, h('i', { style: { background: TYPE_COLOR.account } }), 'Account'), h('span', {}, h('i', { style: { background: TYPE_COLOR.email } }), 'Email address'), h('span', {}, h('i', { style: { background: TYPE_COLOR.phone } }), 'Recovery phone'), h('span', {}, 'Arrow = "relies on". Larger node = more dependents. Red ring = weak/reused single point of failure.'))),
      detail),
    h('div', { class: 'card' }, h('h2', {}, 'What to look at'),
      st.spof.length ? [h('p', {}, `These ${st.spof.length > 1 ? 'items are' : 'item is'} relied on by three or more accounts. Losing or compromising one would cascade. Protect them with a strong unique password, 2FA and a recovery method you control.`),
        h('ul', { class: 'list' }, st.spof.slice(0, 8).map((id) => h('li', { onclick: () => select(id) }, h('div', { class: 'grow' }, h('div', { class: 'name' }, nm(id)), h('div', { class: 'sub' }, `${byId.get(id).dependents} dependent accounts · ${byId.get(id).type}`)), byId.get(id).risk === 'high' && pill('weak / reused', 'danger'))))]
        : h('p', { class: 'muted' }, 'No single point of failure found. Note the map only knows what you enter: fill in email addresses and recovery details on each login for a fuller picture.'),
      st.cycles.length > 0 && [h('h3', {}, 'Circular recovery'), h('p', { class: 'muted small' }, 'These accounts recover each other, so losing both at once would leave no way back in.'), h('ul', {}, st.cycles.map(([x, y]) => h('li', {}, `${nm(x)} ↔ ${nm(y)}`)))],
      st.isolated.length > 0 && h('p', { class: 'muted small' }, `${st.isolated.length} account${st.isolated.length > 1 ? 's have' : ' has'} no email or recovery details recorded, so ${st.isolated.length > 1 ? 'they are' : 'it is'} not connected to the rest of the map.`)));
  return el;
}
