// Tiny DOM helpers. Everything is built with textContent / setAttribute (never innerHTML) so stored data cannot inject markup.
const SVG_NS = 'http://www.w3.org/2000/svg';

export function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  applyAttrs(el, attrs);
  append(el, kids);
  return el;
}
export function s(tag, attrs, ...kids) {
  const el = document.createElementNS(SVG_NS, tag);
  applyAttrs(el, attrs);
  append(el, kids);
  return el;
}
function applyAttrs(el, attrs) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'class') el.setAttribute('class', v);
    else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
    else if (k === 'value' && 'value' in el) el.value = v;
    else if (k === 'checked' || k === 'disabled' || k === 'selected' || k === 'readOnly' || k === 'required' || k === 'multiple') { if (v) el[k] = true; }
    else el.setAttribute(k, v === true ? '' : String(v));
  }
}
function append(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
}
export const clear = (el) => { while (el.firstChild) el.removeChild(el.firstChild); return el; };
/** Replace an element's children, flattening arrays and skipping false/null (native replaceChildren would print them as text). */
export const fill = (el, ...kids) => { clear(el); append(el, kids); return el; };

// ---------- icons (24x24 stroke icons) ----------
const ICONS = {
  home: 'M3 11l9-8 9 8M5 10v10h5v-6h4v6h5V10',
  key: 'M15 7a4 4 0 11-3.9 4.9L4 19v2h3v-2h2v-2h2l1.6-1.6A4 4 0 0115 7z',
  shield: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3zM9 12l2 2 4-4',
  clock: 'M12 7v5l3 2M12 21a9 9 0 100-18 9 9 0 000 18z',
  map: 'M6 6a2 2 0 100 .01M18 6a2 2 0 100 .01M12 18a2 2 0 100 .01M7.5 7.5l3.5 9M16.5 7.5L13 16.5M8 6h8',
  device: 'M4 5h16v11H4zM2 19h20',
  sync: 'M20 11a8 8 0 00-14.5-4M4 5v4h4M4 13a8 8 0 0014.5 4M20 19v-4h-4',
  gear: 'M12 15a3 3 0 100-6 3 3 0 000 6zM19 12a7 7 0 00-.1-1.2l2-1.5-2-3.4-2.3 1a7 7 0 00-2-1.2L14.2 3h-4l-.4 2.7a7 7 0 00-2 1.2l-2.3-1-2 3.4 2 1.5a7 7 0 000 2.4l-2 1.5 2 3.4 2.3-1a7 7 0 002 1.2l.4 2.7h4l.4-2.7a7 7 0 002-1.2l2.3 1 2-3.4-2-1.5c.1-.4.1-.8.1-1.2z',
  puzzle: 'M10 4a2 2 0 114 0v2h4v4h-2a2 2 0 100 4h2v4h-4v-2a2 2 0 10-4 0v2H6v-4h2a2 2 0 100-4H6V6h4V4z',
  plus: 'M12 5v14M5 12h14',
  search: 'M11 18a7 7 0 100-14 7 7 0 000 14zM21 21l-5-5',
  copy: 'M9 9h10v12H9zM5 15V3h10',
  eye: 'M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zM12 15a3 3 0 100-6 3 3 0 000 6z',
  eyeoff: 'M3 3l18 18M10.6 6.1A9 9 0 0112 6c6 0 10 6 10 6a17 17 0 01-3.2 3.7M6.6 6.6A17 17 0 002 12s4 7 10 7a9 9 0 004.4-1.1',
  star: 'M12 3l2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1L3.2 9.5l6.1-.9z',
  trash: 'M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13',
  edit: 'M4 20h4L19 9l-4-4L4 16v4zM13 7l4 4',
  external: 'M14 4h6v6M20 4l-9 9M18 14v6H4V6h6',
  lock: 'M6 11h12v10H6zM8 11V7a4 4 0 118 0v4',
  unlock: 'M6 11h12v10H6zM8 11V7a4 4 0 017.5-2',
  logout: 'M9 4H4v16h5M16 8l4 4-4 4M20 12H9',
  warn: 'M12 3l10 18H2L12 3zM12 10v5M12 18v.01',
  check: 'M5 12l5 5 9-10',
  x: 'M6 6l12 12M18 6L6 18',
  refresh: 'M20 11a8 8 0 00-14.5-4M4 5v4h4M4 13a8 8 0 0014.5 4M20 19v-4h-4',
  download: 'M12 4v11M7 11l5 5 5-5M4 20h16',
  upload: 'M12 16V5M7 9l5-5 5 5M4 20h16',
  folder: 'M3 6h7l2 2h9v11H3z',
  tag: 'M3 3h8l10 10-8 8L3 11V3zM7.5 7.5v.01',
  bell: 'M6 16V11a6 6 0 1112 0v5l2 2H4l2-2zM10 21h4',
  qr: 'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h3v3h-3zM20 14v6h-3',
  wand: 'M5 19L17 7M15 5l4 4M6 4v3M4.5 5.5h3M19 14v3M17.5 15.5h3',
  menu: 'M4 6h16M4 12h16M4 18h16',
  passkey: 'M9 12a4 4 0 100-8 4 4 0 000 8zM2 21v-1a6 6 0 0112 0v1M17 14v6M17 14h4M17 17h3',
};
export function icon(name, size = 18) {
  const svg = s('svg', { viewBox: '0 0 24 24', width: size, height: size, fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', class: 'icon' });
  svg.append(s('path', { d: ICONS[name] || ICONS.key }));
  return svg;
}
export const logoMark = (size = 28) => {
  const svg = s('svg', { viewBox: '0 0 32 32', width: size, height: size, 'aria-hidden': 'true' });
  svg.append(
    s('path', { d: 'M16 2l12 4.5V16c0 7.2-5 11.6-12 14C9 27.600 4 23.200 4 16V6.500L16 2z', fill: 'var(--accent)' }),
    s('path', { d: 'M10.500 11.500L16 22l5.500-10.500', fill: 'none', stroke: '#fff', 'stroke-width': 2.800, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' })
  );
  return svg;
};

// ---------- toasts ----------
export function toast(message, kind = 'info', ms = 4000) {
  let host = document.getElementById('toasts');
  if (!host) { host = h('div', { id: 'toasts', role: 'status', 'aria-live': 'polite' }); document.body.append(host); }
  const el = h('div', { class: `toast ${kind}` }, message);
  host.append(el);
  setTimeout(() => el.remove(), ms);
}

// ---------- modal ----------
/** Opens a modal. `render(close)` returns the body element. Resolves with the value passed to close(). */
export function modal({ title, render, wide = false, dismissible = true }) {
  return new Promise((resolve) => {
    const prevFocus = document.activeElement;
    const back = h('div', { class: 'backdrop' });
    const box = h('div', { class: 'modal' + (wide ? ' wide' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': title });
    const close = (v) => { back.remove(); document.removeEventListener('keydown', onKey, true); prevFocus?.focus?.(); resolve(v); };
    const onKey = (e) => { if (e.key === 'Escape' && dismissible) { e.stopPropagation(); close(undefined); } };
    document.addEventListener('keydown', onKey, true);
    box.append(h('div', { class: 'modal-head' }, h('h2', {}, title), dismissible && h('button', { class: 'icon-btn', 'aria-label': 'Close', onclick: () => close(undefined) }, icon('x'))), render(close));
    back.append(box);
    if (dismissible) back.addEventListener('mousedown', (e) => { if (e.target === back) close(undefined); });
    document.body.append(back);
    (box.querySelector('[autofocus]') || box.querySelector('input,select,textarea,button.primary'))?.focus();
  });
}
export const confirmDialog = (title, message, { confirmLabel = 'Confirm', danger = false } = {}) =>
  modal({
    title,
    render: (close) => h('div', { class: 'modal-body' }, h('p', {}, message), h('div', { class: 'row end' }, h('button', { onclick: () => close(false) }, 'Cancel'), h('button', { class: danger ? 'danger' : 'primary', autofocus: true, onclick: () => close(true) }, confirmLabel))),
  }).then(Boolean);

/** Asks for the master password again (for sensitive actions). Resolves with the password or null. */
export const promptPassword = (title, message) =>
  modal({
    title,
    render: (close) => {
      const input = h('input', { type: 'password', autocomplete: 'current-password', autofocus: true, 'aria-label': 'Master password' });
      const go = () => close(input.value || null);
      input.addEventListener('keydown', (e) => e.key === 'Enter' && go());
      return h('div', { class: 'modal-body' }, h('p', {}, message), input, h('div', { class: 'row end' }, h('button', { onclick: () => close(null) }, 'Cancel'), h('button', { class: 'primary', onclick: go }, 'Continue')));
    },
  });

// ---------- misc ----------
let clipTimer = null;
export async function copyText(text, { label = 'Copied', clearAfterSec = 30 } = {}) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    toast('Could not access the clipboard', 'error');
    return;
  }
  toast(clearAfterSec ? `${label} - clipboard clears in ${clearAfterSec}s` : label, 'success', 2500);
  clearTimeout(clipTimer);
  if (clearAfterSec) {
    clipTimer = setTimeout(async () => {
      try { if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText(''); } catch { try { await navigator.clipboard.writeText(''); } catch { /* ignore */ } }
    }, clearAfterSec * 1000);
  }
}
export const fmtDate = (ts) => (ts ? new Date(ts).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '-');
export function ago(ts) {
  if (!ts) return 'never';
  const sec = Math.round((Date.now() - (typeof ts === 'string' ? Date.parse(ts) : ts)) / 1000);
  if (sec < 45) return 'just now';
  const units = [['minute', 60], ['hour', 3600], ['day', 86400], ['month', 2_592_000], ['year', 31_536_000]];
  let out = 'just now';
  for (const [n, d] of units) if (sec >= d) { const v = Math.floor(sec / d); out = `${v} ${n}${v > 1 ? 's' : ''} ago`; }
  return out;
}
export function downloadFile(name, content, type = 'application/json') {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = h('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
export const debounce = (fn, ms = 200) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
export const emptyState = (title, text, action) => h('div', { class: 'empty' }, h('h3', {}, title), h('p', { class: 'muted' }, text), action);

export function field(label, input, hint) {
  return h('label', { class: 'field' }, h('span', { class: 'label' }, label), input, hint && h('span', { class: 'hint' }, hint));
}
export function strengthBar(result) {
  const colors = ['var(--danger)', 'var(--danger)', 'var(--warn)', 'var(--ok)', 'var(--ok)'];
  return h('div', { class: 'strength', title: `${result.label} (about ${result.bits} bits)` },
    h('div', { class: 'bar' }, h('div', { class: 'fill', style: { width: `${(result.score + 1) * 20}%`, background: colors[result.score] } })),
    h('span', { class: 'muted small' }, result.label + (result.warnings[0] ? ` - ${result.warnings[0]}` : '')));
}
export const pill = (text, kind = '') => h('span', { class: `pill ${kind}` }, text);
