import { h, icon, field, strengthBar, copyText, fill } from '../ui.js';
import { generatePassword, generatePassphrase, passwordEntropyBits, passphraseEntropyBits } from '/shared/generator.js';
import { estimateStrength } from '/shared/strength.js';

/** Reusable generator widget. `onUse(password)` adds a "Use this" button (used by the item editor). */
export function generatorPanel(app, { onUse } = {}) {
  const saved = app.vault.settings().generator;
  const o = { ...saved };
  const out = h('input', { type: 'text', readOnly: true, class: 'mono', 'aria-label': 'Generated password', style: { fontSize: '1.05rem' } });
  const meter = h('div');
  const entropy = h('span', { class: 'muted small' });
  const opts = h('div');
  const persist = () => app.vault.saveSettings({ generator: o }).catch(() => {});

  const regen = () => {
    try {
      out.value = o.mode === 'passphrase'
        ? generatePassphrase({ words: o.words, separator: o.separator ?? '-', capitalize: !!o.capitalize, includeNumber: !!o.includeNumber })
        : generatePassword(o);
      entropy.textContent = `~${o.mode === 'passphrase' ? passphraseEntropyBits(o.words) : passwordEntropyBits(o)} bits of entropy`;
      fill(meter, strengthBar(estimateStrength(out.value)));
    } catch (e) { out.value = ''; entropy.textContent = e.message; fill(meter, ); }
  };
  const check = (key, label) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: !!o[key], onchange: (e) => { o[key] = e.target.checked; persist(); regen(); } }), label);
  const slider = (key, label, min, max) => {
    const val = h('strong', {}, String(o[key]));
    const r = h('input', { type: 'range', min, max, value: o[key], 'aria-label': label, oninput: (e) => { o[key] = Number(e.target.value); val.textContent = o[key]; regen(); }, onchange: persist });
    return h('div', { class: 'field' }, h('div', { class: 'row between' }, h('span', { class: 'label' }, label), val), r);
  };
  const drawOpts = () => {
    fill(opts, 
      h('div', { class: 'row', style: { marginBottom: '.6rem' } },
        ...['password', 'passphrase'].map((m) => h('button', { class: o.mode === m ? 'primary' : '', onclick: () => { o.mode = m; persist(); drawOpts(); regen(); } }, m === 'password' ? 'Password' : 'Passphrase'))),
      o.mode === 'passphrase'
        ? h('div', {}, slider('words', 'Words', 3, 12),
          field('Separator', h('input', { type: 'text', maxlength: 3, value: o.separator ?? '-', oninput: (e) => { o.separator = e.target.value; regen(); }, onchange: persist })),
          check('capitalize', 'Capitalize words'), check('includeNumber', 'Include a number'),
          h('p', { class: 'hint' }, 'Words come from the EFF large wordlist (7,776 words, about 12.9 bits each).'))
        : h('div', {}, slider('length', 'Length', 8, 64), check('uppercase', 'Uppercase letters (A-Z)'), check('lowercase', 'Lowercase letters (a-z)'), check('numbers', 'Numbers (0-9)'), check('symbols', 'Special characters (!@#$...)'), check('excludeAmbiguous', 'Exclude ambiguous characters (I l 1 O 0 o | quotes)')));
  };
  drawOpts();
  regen();
  return h('div', {},
    h('div', { class: 'row' }, h('div', { class: 'grow' }, out),
      h('button', { class: 'icon-btn', 'aria-label': 'Regenerate', title: 'Regenerate', onclick: regen }, icon('refresh')),
      h('button', { class: 'icon-btn', 'aria-label': 'Copy', title: 'Copy', onclick: () => copyText(out.value, { label: 'Password copied', clearAfterSec: app.vault.settings().clipboardClearSeconds }) }, icon('copy'))),
    meter, entropy, h('div', { style: { height: '.8rem' } }), opts,
    onUse && h('div', { class: 'row end' }, h('button', { class: 'primary', onclick: () => onUse(out.value) }, 'Use this password')));
}

export default function (app) {
  return h('div', {}, h('div', { class: 'page-head' }, h('h1', {}, 'Password generator')),
    h('div', { class: 'card', style: { maxWidth: '640px' } }, generatorPanel(app)),
    h('p', { class: 'muted small' }, 'Generated locally with your browser\'s cryptographically secure random number generator. Nothing is sent to any server.'));
}
