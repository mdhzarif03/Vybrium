import { h, s, icon, modal, field, toast, copyText, confirmDialog, emptyState, debounce, fill } from '../ui.js';
import { generateTOTP, secondsRemaining, parseOtpauth, base32Decode } from '/shared/totp.js';

let jsqrPromise;
function loadJsQR() {
  if (globalThis.jsQR) return Promise.resolve(globalThis.jsQR);
  jsqrPromise ||= new Promise((resolve, reject) => {
    const sc = document.createElement('script');
    sc.src = '/vendor/jsQR.js';
    sc.onload = () => resolve(globalThis.jsQR);
    sc.onerror = () => reject(new Error('Could not load the QR decoder'));
    document.head.append(sc);
  });
  return jsqrPromise;
}
async function decodeQrFromImageData(imageData) {
  const jsQR = await loadJsQR();
  return jsQR(imageData.data, imageData.width, imageData.height, { inversionAttempts: 'attemptBoth' })?.data || null;
}
async function decodeQrFromFile(file) {
  const bmp = await createImageBitmap(file);
  const scale = Math.min(1, 1600 / Math.max(bmp.width, bmp.height));
  const c = document.createElement('canvas');
  c.width = Math.round(bmp.width * scale);
  c.height = Math.round(bmp.height * scale);
  const ctx = c.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(bmp, 0, 0, c.width, c.height);
  return decodeQrFromImageData(ctx.getImageData(0, 0, c.width, c.height));
}

export function ring(entry) {
  const R = 15;
  const C = 2 * Math.PI * R;
  const fg = s('circle', { class: 'fg', cx: 18, cy: 18, r: R, 'stroke-dasharray': C });
  const txt = s('text', { x: 18, y: 18 });
  const svg = s('svg', { class: 'ring', viewBox: '0 0 36 36', role: 'img', 'aria-label': 'Time remaining' }, s('circle', { class: 'bg', cx: 18, cy: 18, r: R }), fg, txt);
  svg.update = () => {
    const left = secondsRemaining(entry);
    const period = entry.period || 30;
    fg.setAttribute('stroke-dashoffset', String(C * (1 - left / period)));
    txt.textContent = String(left);
    svg.classList.toggle('low', left <= 5);
  };
  svg.update();
  return svg;
}

export function formatCode(code) { return code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code.length === 8 ? `${code.slice(0, 4)} ${code.slice(4)}` : code; }

export async function editTotp(app, existing, prefill = {}) {
  const e = { issuer: '', account: '', secret: '', period: 30, digits: 6, algorithm: 'SHA1', ...prefill, ...existing };
  return modal({
    title: existing ? 'Edit authenticator entry' : 'Add authenticator account',
    render: (close) => {
      const issuer = h('input', { value: e.issuer, autofocus: true, placeholder: 'e.g. GitHub' });
      const account = h('input', { value: e.account, placeholder: 'you@example.com' });
      const secret = h('input', { value: e.secret, class: 'mono', autocomplete: 'off', spellcheck: 'false', placeholder: 'Base32 secret key' });
      const period = h('input', { type: 'number', min: 5, max: 300, value: e.period });
      const digits = h('select', {}, [6, 7, 8].map((d) => h('option', { value: d, selected: d === e.digits }, `${d} digits`)));
      const algo = h('select', {}, ['SHA1', 'SHA256', 'SHA512'].map((a) => h('option', { value: a, selected: a === e.algorithm }, a)));
      const folder = h('input', { value: e.group || '', placeholder: 'Group (optional)', list: 'totp-groups' });
      const groups = h('datalist', { id: 'totp-groups' }, [...new Set(app.vault.totps().map((t) => t.group).filter(Boolean))].map((g) => h('option', { value: g })));
      const err = h('div', { class: 'notice danger', hidden: true });
      const scanBox = h('div');
      let stream = null;
      const stopCam = () => { stream?.getTracks().forEach((t) => t.stop()); stream = null; fill(scanBox, ); };
      const applyUri = (text) => {
        try {
          const p = parseOtpauth(text);
          issuer.value = p.issuer; account.value = p.account; secret.value = p.secret; period.value = p.period; digits.value = p.digits; algo.value = p.algorithm;
          err.hidden = true; stopCam(); toast('Code details filled in', 'success');
        } catch (ex) { err.textContent = ex.message; err.hidden = false; }
      };
      const scanCam = async () => {
        try {
          stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
        } catch { err.textContent = 'Camera unavailable or permission denied. Upload a screenshot of the QR code instead, or type the secret.'; err.hidden = false; return; }
        const video = h('video', { class: 'scan', playsinline: true, muted: true });
        video.srcObject = stream;
        await video.play();
        fill(scanBox, video, h('button', { onclick: stopCam }, 'Stop camera'));
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        const tick = async () => {
          if (!stream) return;
          if (video.videoWidth) {
            canvas.width = video.videoWidth; canvas.height = video.videoHeight;
            ctx.drawImage(video, 0, 0);
            const text = await decodeQrFromImageData(ctx.getImageData(0, 0, canvas.width, canvas.height));
            if (text && text.startsWith('otpauth://')) return applyUri(text);
          }
          setTimeout(tick, 250);
        };
        tick();
      };
      const file = h('input', { type: 'file', accept: 'image/*', hidden: true, onchange: async (ev) => {
        const f = ev.target.files[0];
        if (!f) return;
        try { const text = await decodeQrFromFile(f); text ? applyUri(text) : (err.textContent = 'No QR code found in that image.', err.hidden = false); } catch (ex) { err.textContent = ex.message; err.hidden = false; }
      } });
      const uri = h('input', { placeholder: 'or paste an otpauth:// link', class: 'mono', onchange: (ev) => ev.target.value && applyUri(ev.target.value) });
      const adv = h('details', {}, h('summary', { class: 'muted small' }, 'Advanced'), h('div', { class: 'grid cols-3', style: { marginTop: '.6rem' } }, field('Period (s)', period), field('Digits', digits), field('Algorithm', algo)));
      const save = async () => {
        try {
          const sec = secret.value.replace(/\s/g, '').toUpperCase();
          base32Decode(sec);
          if (!issuer.value.trim() && !account.value.trim()) throw new Error('Enter an issuer or account name');
          const data = { issuer: issuer.value.trim(), account: account.value.trim(), secret: sec, period: Number(period.value) || 30, digits: Number(digits.value), algorithm: algo.value, group: folder.value.trim(), favorite: !!e.favorite, tags: e.tags || [], createdAt: e.createdAt };
          await generateTOTP(data); // proves the parameters work
          await app.vault.save('totp', data, existing?.id);
          stopCam(); close(true);
        } catch (ex) { err.textContent = ex.message; err.hidden = false; }
      };
      return h('div', { class: 'modal-body' }, err,
        h('div', { class: 'row', style: { marginBottom: '.8rem' } }, h('button', { onclick: scanCam }, icon('qr'), 'Scan QR with camera'), h('button', { onclick: () => file.click() }, icon('upload'), 'Upload QR image'), file),
        scanBox, field('Setup link', uri),
        field('Issuer / service', issuer), field('Account', account), field('Secret key', secret, 'Stored encrypted. Spaces and lowercase are fine.'), field('Group', folder), groups, adv,
        h('div', { class: 'row end' }, h('button', { onclick: () => { stopCam(); close(false); } }, 'Cancel'), h('button', { class: 'primary', onclick: save }, 'Save')));
    },
  });
}

export default function (app) {
  const list = h('div', { class: 'stack' });
  const q = h('input', { type: 'search', placeholder: 'Search authenticator accounts', 'aria-label': 'Search', oninput: debounce(draw, 100) });
  const entries = new Map();
  let timer;

  async function tick() {
    for (const [id, nodes] of entries) {
      const item = app.vault.get(id);
      if (!item) continue;
      nodes.ring.update();
      try { nodes.code.textContent = formatCode(await generateTOTP(item)); nodes.code.dataset.raw = await generateTOTP(item); } catch { nodes.code.textContent = 'Invalid secret'; }
    }
  }
  function draw() {
    entries.clear();
    fill(list, );
    const term = q.value.trim().toLowerCase();
    const items = app.vault.totps().filter((t) => !term || `${t.issuer} ${t.account} ${t.group || ''}`.toLowerCase().includes(term))
      .sort((a, b) => (b.favorite ? 1 : 0) - (a.favorite ? 1 : 0) || (a.group || '').localeCompare(b.group || '') || a.issuer.localeCompare(b.issuer));
    if (!items.length) { list.append(emptyState(term ? 'No matches' : 'No authenticator accounts yet', 'Add a two-factor account by scanning its QR code. Codes are generated on this device and work offline.', !term && h('button', { class: 'primary', onclick: add }, icon('plus'), 'Add account'))); return; }
    let lastGroup = null;
    for (const it of items) {
      if ((it.group || '') !== lastGroup) { lastGroup = it.group || ''; if (lastGroup) list.append(h('h3', { class: 'muted' }, lastGroup)); }
      const r = ring(it);
      const code = h('div', { class: 'totp-code', role: 'button', tabindex: 0, title: 'Click to copy', onclick: () => copyText(code.dataset.raw || '', { label: 'Code copied', clearAfterSec: app.vault.settings().clipboardClearSeconds }) }, '------');
      code.addEventListener('keydown', (e) => (e.key === 'Enter' || e.key === ' ') && code.click());
      entries.set(it.id, { ring: r, code });
      list.append(h('div', { class: 'totp-card' }, r,
        h('div', { class: 'grow' }, h('div', {}, h('strong', {}, it.issuer || it.account), ' ', it.issuer && it.account && h('span', { class: 'muted' }, it.account)), code),
        h('button', { class: `icon-btn ${it.favorite ? 'on' : ''}`, 'aria-label': 'Favorite', onclick: () => app.vault.save('totp', { ...it, favorite: !it.favorite }, it.id) }, icon('star')),
        h('button', { class: 'icon-btn', 'aria-label': 'Edit', onclick: async () => { await editTotp(app, it); } }, icon('edit')),
        h('button', { class: 'icon-btn', 'aria-label': 'Delete', onclick: async () => { if (await confirmDialog('Delete authenticator entry', `Delete ${it.issuer || it.account}? Make sure you can still sign in to that service without this code.`, { danger: true, confirmLabel: 'Delete' })) app.vault.remove(it.id); } }, icon('trash'))));
    }
    tick();
  }
  const add = () => editTotp(app, null);
  draw();
  timer = setInterval(tick, 1000);
  const unsub = app.on((ev) => { if (ev.startsWith('vault:') && ev !== 'vault:status') draw(); });
  const el = h('div', {}, h('div', { class: 'page-head' }, h('h1', {}, 'Authenticator'), h('div', { class: 'row' }, q, h('button', { class: 'primary', onclick: add }, icon('plus'), 'Add account'))), list,
    h('p', { class: 'muted small' }, 'Time-based one-time passwords (RFC 6238). Secrets are encrypted in your vault and synced like everything else; codes are computed locally, even offline.'));
  return { el, cleanup: () => { clearInterval(timer); unsub(); } };
}
