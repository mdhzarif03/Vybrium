// Vybrium content script (classic script, top frame only). It never holds credentials unless the user explicitly
// picks a login on a page whose address matches that login, and it renders its UI inside a closed shadow root.
(() => {
  'use strict';
  if (window.top !== window) return;
  // Callback-style API: available as `chrome` in Chrome, Edge and Firefox.
  const ext = globalThis.chrome ?? globalThis.browser;
  const send = (msg) => new Promise((resolve) => {
    try { ext.runtime.sendMessage(msg, (r) => { void ext.runtime.lastError; resolve(r || { ok: false, error: 'no response' }); }); } catch { resolve({ ok: false, error: 'extension unavailable' }); }
  });

  // ---------------- field detection ----------------
  const visible = (el) => { const r = el.getBoundingClientRect(); const cs = getComputedStyle(el); return r.width > 4 && r.height > 4 && cs.visibility !== 'hidden' && cs.display !== 'none' && !el.disabled; };
  const isPassword = (el) => el instanceof HTMLInputElement && el.type === 'password';
  const isOtp = (el) => el instanceof HTMLInputElement && /^(text|tel|number|)$/.test(el.type) && (el.autocomplete === 'one-time-code' || /(^|[^a-z])(otp|totp|2fa|mfa|verification|authenticator)([^a-z]|$)/i.test(`${el.name} ${el.id}`));
  const isUserCandidate = (el) => el instanceof HTMLInputElement && /^(text|email|tel|)$/.test(el.type) && !isOtp(el) && visible(el) && el.autocomplete !== 'off-never';
  function findUsernameFor(pw) {
    const scope = pw.form || document;
    const all = [...scope.querySelectorAll('input')].filter(isUserCandidate);
    let best = null;
    for (const el of all) { if (el.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING) best = el; }
    return best;
  }
  const pwFields = () => [...document.querySelectorAll('input[type=password]')].filter(visible);
  const isNewPassword = (el) => el.autocomplete === 'new-password';

  // ---------------- fill ----------------
  function setValue(el, value) {
    const proto = Object.getPrototypeOf(el);
    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
    el.focus();
    if (setter) setter.call(el, value); else el.value = value;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }
  function fillLogin({ username, password }, anchor) {
    const pws = pwFields();
    let pw = anchor && isPassword(anchor) ? anchor : pws.find((p) => !isNewPassword(p)) || pws[0];
    let user = anchor && isUserCandidate(anchor) ? anchor : pw ? findUsernameFor(pw) : [...document.querySelectorAll('input')].find(isUserCandidate);
    if (user && username) setValue(user, username);
    if (pw && password) setValue(pw, password);
    return !!(user || pw);
  }

  // ---------------- shadow-DOM UI ----------------
  let host = null; let root = null;
  const CSS = `:host{all:initial} *{box-sizing:border-box;font:13px/1.4 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
  .menu,.banner{position:fixed;z-index:2147483647;background:#fff;color:#15181d;border:1px solid #cdd1d8;border-radius:10px;box-shadow:0 12px 32px rgba(16,20,28,.18),0 2px 6px rgba(16,20,28,.08);overflow:hidden}
  .menu{min-width:240px;max-width:340px}.item{display:flex;gap:.6rem;align-items:center;padding:.55rem .75rem;cursor:pointer;border:0;background:#fff;width:100%;text-align:left;color:inherit}
  .item:hover,.item:focus{background:#e2f3f0;outline:none}.item small{display:block;color:#596069}.head{padding:.4rem .75rem;background:#f6f7f8;color:#596069;font-size:11px;font-weight:500}
  .logo{width:22px;height:22px;border-radius:6px;background:#0b7a6e;color:#fff;display:grid;place-items:center;font-weight:700;flex:none}
  .banner{top:14px;right:14px;width:340px;padding:.9rem}.banner h4{margin:0 0 .3rem;font-size:14px}.banner p{margin:0 0 .7rem;color:#596069;word-break:break-all}
  .row{display:flex;gap:.5rem;flex-wrap:wrap}button.b{padding:.45rem .8rem;border-radius:7px;border:1px solid #cdd1d8;background:#fff;cursor:pointer;color:#15181d}button.b.p{background:#0b7a6e;border-color:#0b7a6e;color:#fff;font-weight:600}
  @media (prefers-color-scheme:dark){.menu,.banner,.item{background:#131518;color:#ececef;border-color:#363b43}.item:hover,.item:focus{background:#0f2b27}.head{background:#1a1d21}button.b{background:#1a1d21;color:#ececef;border-color:#363b43}.item small,.banner p{color:#9ba2ad}}`;
  function ui() {
    if (!host) {
      host = document.createElement('div');
      host.style.cssText = 'all:initial;position:fixed;top:0;left:0;width:0;height:0;z-index:2147483647';
      root = host.attachShadow({ mode: 'closed' });
      const st = document.createElement('style'); st.textContent = CSS; root.append(st);
      (document.documentElement || document.body).append(host);
    }
    return root;
  }
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
  let menu = null; let menuAnchor = null;
  function closeMenu() { menu?.remove(); menu = null; menuAnchor = null; }
  // Clicks must be real user clicks: synthetic events dispatched by page scripts are ignored.
  const onUser = (node, fn) => node.addEventListener('click', (e) => { if (e.isTrusted) fn(e); });

  function openMenu(anchor, sections) {
    closeMenu();
    const r = ui();
    menu = el('div', 'menu'); menu.setAttribute('role', 'menu');
    for (const sec of sections) {
      if (sec.head) menu.append(el('div', 'head', sec.head));
      for (const it of sec.items) {
        const b = el('button', 'item'); b.type = 'button'; b.setAttribute('role', 'menuitem');
        const logo = el('span', 'logo', it.logo || 'V'); const t = el('span'); t.append(document.createTextNode(it.title)); if (it.sub) t.append(el('small', '', it.sub));
        b.append(logo, t); onUser(b, async () => { closeMenu(); await it.run(); }); menu.append(b);
      }
    }
    const rc = anchor.getBoundingClientRect();
    menu.style.top = `${Math.min(window.innerHeight - 20, rc.bottom + 4)}px`;
    menu.style.left = `${Math.max(8, Math.min(window.innerWidth - 350, rc.left))}px`;
    r.append(menu); menuAnchor = anchor;
  }
  document.addEventListener('mousedown', (e) => { if (menu && e.target !== menuAnchor && e.target !== host) closeMenu(); }, true);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeMenu(); }, true);
  window.addEventListener('scroll', closeMenu, { passive: true });

  // ---------------- suggestions ----------------
  async function showSuggestions(anchor) {
    const res = await send({ type: 'cs:matches' });
    if (!res.ok) return;
    const d = res.data;
    const sections = [];
    if (d.state === 'locked') sections.push({ items: [{ title: 'Vybrium is locked', sub: 'Click the Vybrium toolbar icon to unlock', logo: '🔒', run: () => {} }] });
    else if (d.state === 'in') {
      if (isOtp(anchor)) {
        const items = d.logins.filter((l) => l.hasTotp).map((l) => ({ title: `Fill code for ${l.name}`, sub: l.username, run: async () => { const c = await send({ type: 'cs:totp', id: l.id }); if (c.ok) setValue(anchor, c.data.code); } }));
        if (items.length) sections.push({ head: 'Verification code', items });
      } else {
        if (d.logins.length) sections.push({ head: 'Vybrium logins', items: d.logins.map((l) => ({ title: l.name, sub: l.username, run: async () => { const c = await send({ type: 'cs:credential', id: l.id }); if (c.ok) fillLogin(c.data, anchor); } })) });
        if (isPassword(anchor) && isNewPassword(anchor)) sections.push({ head: 'New password', items: [{ title: 'Use a strong generated password', sub: 'Filled into all new-password fields here', logo: '✦', run: async () => { const g = await send({ type: 'cs:generate' }); if (g.ok) pwFields().filter(isNewPassword).forEach((p) => setValue(p, g.data.password)); } }] });
      }
    }
    if (sections.length) openMenu(anchor, sections);
  }
  const armed = new WeakSet();
  function arm(input) {
    if (armed.has(input)) return;
    armed.add(input);
    const go = () => { if (menuAnchor !== input) showSuggestions(input); };
    input.addEventListener('focus', go);
    input.addEventListener('click', go);
  }
  function scan() {
    for (const pw of pwFields()) { arm(pw); const u = findUsernameFor(pw); if (u) arm(u); }
    document.querySelectorAll('input').forEach((i) => { if (isOtp(i) && visible(i)) arm(i); });
  }
  scan();
  new MutationObserver(() => { clearTimeout(scan.t); scan.t = setTimeout(scan, 300); }).observe(document.documentElement, { childList: true, subtree: true });

  // ---------------- capture on submit ----------------
  let lastCapture = 0;
  async function capture() {
    if (Date.now() - lastCapture < 1500) return;
    // Prefer a filled password field that is not a "new password" confirmation duplicate.
    const pws = pwFields().filter((p) => p.value);
    if (!pws.length) return;
    const pw = pws.find((p) => isNewPassword(p)) || pws[0];
    const user = findUsernameFor(pw);
    lastCapture = Date.now();
    const r = await send({ type: 'cs:capture', username: user?.value || '', password: pw.value });
    if (r.ok && r.data.ok) setTimeout(checkPending, 1200);
  }
  document.addEventListener('submit', () => { capture(); }, true);
  document.addEventListener('click', (e) => {
    const b = e.target instanceof Element ? e.target.closest('button, input[type=submit], input[type=button], [role=button]') : null;
    if (b && e.isTrusted && pwFields().some((p) => p.value) && (!b.form || b.type === 'submit' || b.getAttribute('type') === 'submit' || b.tagName === 'BUTTON')) capture();
  }, true);
  document.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.isTrusted && isPassword(e.target)) capture(); }, true);

  // ---------------- save / update banner ----------------
  async function checkPending() {
    const r = await send({ type: 'cs:pending' });
    if (!r.ok || !r.data.pending) return;
    const p = r.data.pending;
    const root2 = ui();
    const b = el('div', 'banner'); b.setAttribute('role', 'dialog');
    b.append(el('h4', '', p.action === 'update' ? 'Update saved password?' : 'Save this login to Vybrium?'),
      el('p', '', `${p.username || '(no username)'} on ${p.host}${p.existingName ? ` - replaces the password of "${p.existingName}"` : ''}`));
    const row = el('div', 'row');
    const mk = (label, cls, decision) => { const x = el('button', `b ${cls}`, label); x.type = 'button'; onUser(x, async () => { b.remove(); await send({ type: 'cs:decide', decision }); }); row.append(x); };
    mk(p.action === 'update' ? 'Update' : 'Save', 'p', 'accept'); mk('Not now', '', 'dismiss'); mk('Never for this site', '', 'never');
    b.append(row); root2.append(b);
    setTimeout(() => b.remove(), 60_000);
  }
  checkPending();

  // ---------------- popup "Fill" button ----------------
  ext.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (sender.id !== ext.runtime.id) return false;
    if (msg?.type === 'fill') { sendResponse({ ok: fillLogin({ username: msg.username, password: msg.password }) }); return false; }
    return false;
  });
})();
